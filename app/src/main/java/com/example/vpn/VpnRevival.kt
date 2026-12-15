package com.example.vpn

import android.app.AlarmManager
import android.app.PendingIntent
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.net.VpnService
import android.os.SystemClock
import com.example.NetWallApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.launch

/** Watchdog alarms that bring the VPN back if the process is killed while it should be running. */
object VpnRevival {
    private const val REQUEST_CODE = 4401
    private const val BACKUP_REQUEST_CODE = 4402

    fun schedule(context: Context, delayMs: Long) {
        runCatching {
            val alarms = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            alarms.setAndAllowWhileIdle(AlarmManager.ELAPSED_REALTIME_WAKEUP, SystemClock.elapsedRealtime() + delayMs, pendingIntent(context))
        }
    }

    /** Second, later watchdog (separate request code) in case the first start was refused or lost. */
    fun scheduleBackup(context: Context, delayMs: Long) {
        runCatching {
            val alarms = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            alarms.setAndAllowWhileIdle(
                AlarmManager.ELAPSED_REALTIME_WAKEUP,
                SystemClock.elapsedRealtime() + delayMs,
                pendingIntent(context, BACKUP_REQUEST_CODE)
            )
        }
    }

    fun cancel(context: Context) {
        runCatching {
            val alarms = context.getSystemService(Context.ALARM_SERVICE) as? AlarmManager ?: return
            alarms.cancel(pendingIntent(context))
            alarms.cancel(pendingIntent(context, BACKUP_REQUEST_CODE))
        }
    }

    private fun pendingIntent(context: Context, code: Int = REQUEST_CODE): PendingIntent = PendingIntent.getBroadcast(
        context,
        code,
        Intent(context, VpnReviveReceiver::class.java).apply { action = FirewallVpnService.ACTION_REVIVE },
        PendingIntent.FLAG_UPDATE_CURRENT or PendingIntent.FLAG_IMMUTABLE
    )

    /** Runs [block] off the main thread for a broadcast, keeping the receiver alive until it finishes. */
    internal fun BroadcastReceiver.async(block: suspend () -> Unit) {
        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                runCatching { block() }
            } finally {
                pending.finish()
            }
        }
    }
}

class VpnReviveReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (FirewallVpnService.isEngineActive()) return
        val app = context.applicationContext as? NetWallApp ?: return
        with(VpnRevival) {
            async {
                val desired = app.container.settingsRepository.settingsFlow.first().vpnDesiredEnabled
                if (desired && !FirewallVpnService.isEngineActive() && VpnService.prepare(context) == null) {
                    // Background starts can be refused (ForegroundServiceStartNotAllowed): try again shortly.
                    runCatching { FirewallVpnService.startService(context, FirewallVpnService.ACTION_REVIVE) }
                        .onFailure { schedule(context, delayMs = 5_000L) }
                }
            }
        }
    }
}

class BootReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        if (intent.action != Intent.ACTION_BOOT_COMPLETED) return
        val app = context.applicationContext as? NetWallApp ?: return
        with(VpnRevival) {
            async {
                val desired = app.container.settingsRepository.settingsFlow.first().vpnDesiredEnabled
                if (desired && VpnService.prepare(context) == null) {
                    FirewallVpnService.startService(context)
                }
            }
        }
    }
}
