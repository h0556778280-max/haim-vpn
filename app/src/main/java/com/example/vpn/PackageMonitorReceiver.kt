package com.example.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.example.NetWallApp
import com.example.ipc.FirewallIpcContract
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.launch

class PackageMonitorReceiver : BroadcastReceiver() {
    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        val pkg = intent.data?.schemeSpecificPart?.trim()?.takeIf { it.isNotEmpty() } ?: return
        val app = context.applicationContext as? NetWallApp ?: return
        if (pkg == context.packageName) return

        val pending = goAsync()
        CoroutineScope(Dispatchers.IO).launch {
            try {
                val repo = app.container.repository
                when (action) {
                    Intent.ACTION_PACKAGE_REMOVED -> {
                        val isReplacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)
                        if (!isReplacing) {
                            repo.onPackageUninstalled(pkg)
                        }
                    }
                    Intent.ACTION_PACKAGE_FULLY_REMOVED -> {
                        repo.onPackageUninstalled(pkg)
                    }
                    Intent.ACTION_PACKAGE_ADDED,
                    Intent.ACTION_PACKAGE_REPLACED -> {
                        repo.onPackageInstalledOrReplaced(pkg)
                    }
                }
                val resolver = context.contentResolver
                resolver.notifyChange(FirewallIpcContract.URI_APPS, null)
                resolver.notifyChange(FirewallIpcContract.URI_APP_RULES, null)
                resolver.notifyChange(FirewallIpcContract.URI_DOMAIN_RULES, null)
                resolver.notifyChange(FirewallIpcContract.URI_SIGNATURES, null)
                resolver.notifyChange(FirewallIpcContract.URI_STATUS, null)
                resolver.notifyChange(FirewallIpcContract.URI_LOGS, null)
            } finally {
                pending.finish()
            }
        }
    }
}
