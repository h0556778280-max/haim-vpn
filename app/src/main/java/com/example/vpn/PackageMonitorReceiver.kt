package com.example.vpn

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import com.example.NetWallApp
import com.example.data.repository.FirewallRepository
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Event-driven package tracking: Android tells us about every install, replace and removal, so
 * signatures never have to be polled. Rule-change notifications to the settings app come from
 * the provider, which observes the Room tables.
 */
class PackageMonitorReceiver : BroadcastReceiver() {

    override fun onReceive(context: Context, intent: Intent) {
        val action = intent.action ?: return
        val packageName = intent.data?.schemeSpecificPart?.trim().orEmpty()
        if (packageName.isEmpty() || packageName == context.packageName) return
        val app = context.applicationContext as? NetWallApp ?: return
        val replacing = intent.getBooleanExtra(Intent.EXTRA_REPLACING, false)

        val pending = goAsync()
        scope.launch {
            // This process also hosts the always-on engine: nothing may escape from here.
            try {
                runCatching { dispatch(app.container.repository, action, packageName, replacing) }
            } finally {
                pending.finish()
            }
        }
    }

    private suspend fun dispatch(
        repository: FirewallRepository,
        action: String,
        packageName: String,
        replacing: Boolean
    ) {
        when (action) {
            // A "removed" broadcast during an update is followed by "replaced", so it is ignored.
            Intent.ACTION_PACKAGE_REMOVED -> if (!replacing) repository.onPackageUninstalled(packageName)
            Intent.ACTION_PACKAGE_FULLY_REMOVED -> repository.onPackageUninstalled(packageName)
            Intent.ACTION_PACKAGE_ADDED,
            Intent.ACTION_PACKAGE_REPLACED -> repository.onPackageInstalledOrReplaced(packageName)
        }
    }

    private companion object {
        val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }
}
