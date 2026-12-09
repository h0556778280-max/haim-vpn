package com.example.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.example.NetWallApp
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

class PackageMonitorReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        val pkg = intent.data?.schemeSpecificPart?.trim()?.takeIf { it.isNotEmpty() } ?: return
        val app = context.applicationContext as? NetWallApp ?: return
        if (pkg == context.packageName) return
        val isReplacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)

        val pending = goAsync()
        scope.launch {
            // Never let an exception escape: this process also hosts the always-on VPN engine.
            try {
                runCatching {
                    val repo = app.container.repository
                    when (action) {
                        Intent.ACTION_PACKAGE_REMOVED -> {
                            if (!isReplacing) repo.onPackageUninstalled(pkg)
                        }
                        Intent.ACTION_PACKAGE_FULLY_REMOVED -> repo.onPackageUninstalled(pkg)
                        Intent.ACTION_PACKAGE_ADDED,
                        Intent.ACTION_PACKAGE_REPLACED -> repo.onPackageInstalledOrReplaced(pkg)
                        else -> Unit
                    }
                    Unit
                }
            } finally {
                pending.finish()
            }
            // Content observers are already notified by FirewallControlProvider, which observes
            // the Room flows (apps/rules/signatures) — no need to fan out six notifications here.
        }
    }

    private companion object {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }
}
