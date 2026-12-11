package com.example.settings

import android.content.Context
import android.content.Intent
import android.provider.Settings
import android.security.KeyChain
import com.example.settings.ipc.FirewallIpcContract

/** Hand-offs to other apps and system screens. Every one is best-effort: a missing target is silently ignored. */
internal object SystemIntents {

    fun openVpnApp(context: Context) {
        runCatching {
            context.packageManager.getLaunchIntentForPackage(FirewallIpcContract.VPN_APP_PACKAGE)?.let {
                context.startActivity(it.addFlags(Intent.FLAG_ACTIVITY_NEW_TASK))
            }
        }
    }

    fun openVpnSettings(context: Context) = openSystemScreen(context, Settings.ACTION_VPN_SETTINGS)

    fun openBatterySettings(context: Context) =
        openSystemScreen(context, Settings.ACTION_IGNORE_BATTERY_OPTIMIZATION_SETTINGS)

    /** Asks Android to install the VPN app's CA; falls back to the security settings if the installer is missing. */
    fun installCaCertificate(context: Context, der: ByteArray) {
        runCatching {
            context.startActivity(
                KeyChain.createInstallIntent().apply {
                    putExtra(KeyChain.EXTRA_CERTIFICATE, der)
                    putExtra(KeyChain.EXTRA_NAME, "NetWall Path Filter CA")
                }
            )
        }.onFailure { openSystemScreen(context, Settings.ACTION_SECURITY_SETTINGS) }
    }

    private fun openSystemScreen(context: Context, action: String) {
        runCatching { context.startActivity(Intent(action).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)) }
    }
}
