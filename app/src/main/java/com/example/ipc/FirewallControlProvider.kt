package com.example.ipc

import android.content.ContentProvider
import android.content.ContentValues
import android.content.UriMatcher
import android.database.Cursor
import android.net.Uri
import android.os.Bundle
import com.example.AppContainer
import com.example.NetWallApp
import com.example.vpn.FirewallVpnService
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.conflate
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking

/**
 * The only door into the firewall's data. The settings app (same signature) reads tables through [query]
 * and changes anything through [call]; change notifications are pushed to its ContentObserver.
 *
 * Tables are defined in [ProviderTables], commands in [ProviderCommands].
 */
class FirewallControlProvider : ContentProvider() {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val uriMatcher = UriMatcher(UriMatcher.NO_MATCH).apply {
        addURI(FirewallIpcContract.AUTHORITY, "status", CODE_STATUS)
        addURI(FirewallIpcContract.AUTHORITY, "apps", CODE_APPS)
        addURI(FirewallIpcContract.AUTHORITY, "app_rules", CODE_APP_RULES)
        addURI(FirewallIpcContract.AUTHORITY, "domain_rules", CODE_DOMAIN_RULES)
        addURI(FirewallIpcContract.AUTHORITY, "logs", CODE_LOGS)
        addURI(FirewallIpcContract.AUTHORITY, "signatures", CODE_SIGNATURES)
    }

    private val container: AppContainer? get() = (context?.applicationContext as? NetWallApp)?.container

    // ---- Change notifications ------------------------------------------------------------------

    override fun onCreate(): Boolean {
        val resolver = context?.contentResolver ?: return true
        val c = container ?: return true

        // Each source flow tells the settings app which URIs to refetch. [minGapMs] throttles chatty sources.
        fun watch(flow: Flow<*>, vararg uris: Uri, skipFirst: Boolean = true, minGapMs: Long = 0L) {
            scope.launch {
                runCatching {
                    (if (skipFirst) flow.drop(1) else flow).conflate().collect {
                        uris.forEach { uri -> resolver.notifyChange(uri, null) }
                        if (minGapMs > 0L) delay(minGapMs)
                    }
                }
            }
        }

        watch(FirewallVpnService.vpnStats, FirewallIpcContract.URI_STATUS, skipFirst = false, minGapMs = 1000L)
        watch(c.networkDetector.networkContext, FirewallIpcContract.URI_STATUS)
        watch(c.repository.settingsFlow, FirewallIpcContract.URI_STATUS)
        watch(c.repository.installedApps, FirewallIpcContract.URI_APPS)
        watch(c.repository.appRulesFlow, FirewallIpcContract.URI_APP_RULES)
        watch(c.repository.domainRulesFlow, FirewallIpcContract.URI_DOMAIN_RULES)
        watch(c.repository.recentLogsFlow, FirewallIpcContract.URI_LOGS, minGapMs = 400L)
        watch(c.repository.appSignaturesFlow, FirewallIpcContract.URI_SIGNATURES, FirewallIpcContract.URI_STATUS)
        return true
    }

    // ---- Reads ----------------------------------------------------------------------------------

    override fun query(
        uri: Uri,
        projection: Array<out String>?,
        selection: String?,
        selectionArgs: Array<out String>?,
        sortOrder: String?
    ): Cursor? {
        val c = container ?: return null
        val repo = c.repository

        val cursor = when (uriMatcher.match(uri)) {
            CODE_STATUS -> {
                c.networkDetector.refreshCaCertStatus()
                c.networkDetector.refreshConnectionIdentity()
                ProviderTables.status.cursor(
                    listOf(
                        StatusSnapshot(
                            stats = FirewallVpnService.vpnStats.value,
                            net = c.networkDetector.networkContext.value,
                            settings = c.ruleEvaluator.getCurrentSettings(),
                            protectedSignatureCount = repo.countAppSignaturesSync()
                        )
                    )
                )
            }
            CODE_APPS -> ProviderTables.apps.cursor(repo.installedApps.value.page(uri))
            CODE_APP_RULES -> ProviderTables.appRules.cursor(repo.getAllAppRulesSync().page(uri))
            CODE_DOMAIN_RULES -> ProviderTables.domainRules.cursor(repo.getAllDomainRulesSync().page(uri))
            CODE_LOGS -> ProviderTables.logs.cursor(repo.getRecentLogsSync(LOG_ROWS))
            CODE_SIGNATURES -> ProviderTables.signatures.cursor(repo.getAllAppSignaturesSync().page(uri))
            else -> return null
        }
        // Observers are registered on the table URI itself, so strip paging parameters.
        cursor.setNotificationUri(context?.contentResolver, uri.buildUpon().clearQuery().build())
        return cursor
    }

    /** Optional paging (offset/limit query params); without them the full list is returned. */
    private fun <T> List<T>.page(uri: Uri): List<T> {
        val offset = uri.getQueryParameter(FirewallIpcContract.QUERY_OFFSET)?.toIntOrNull()?.coerceAtLeast(0) ?: 0
        val limit = uri.getQueryParameter(FirewallIpcContract.QUERY_LIMIT)?.toIntOrNull()?.coerceIn(1, MAX_PAGE)
        if (offset == 0 && limit == null) return this
        val rest = drop(offset)
        return if (limit != null) rest.take(limit) else rest
    }

    // ---- Writes ---------------------------------------------------------------------------------

    override fun call(method: String, arg: String?, extras: Bundle?): Bundle {
        val result = Bundle()
        val c = container
        if (c == null) {
            result.putBoolean(FirewallIpcContract.KEY_OK, false)
            result.putString(FirewallIpcContract.KEY_ERROR, "Application not ready")
            return result
        }
        val command = ProviderCommands.all[method]
        try {
            if (command != null) {
                runBlocking(Dispatchers.IO) { command.run(CommandScope(c, extras, result)) }
                command.touches.forEach { context?.contentResolver?.notifyChange(it, null) }
            }
            if (!result.containsKey(FirewallIpcContract.KEY_OK)) result.putBoolean(FirewallIpcContract.KEY_OK, true)
        } catch (e: Exception) {
            result.putBoolean(FirewallIpcContract.KEY_OK, false)
            result.putString(FirewallIpcContract.KEY_ERROR, e.message)
        }
        return result
    }

    override fun getType(uri: Uri): String? = null
    override fun insert(uri: Uri, values: ContentValues?): Uri? = null
    override fun delete(uri: Uri, selection: String?, selectionArgs: Array<out String>?): Int = 0
    override fun update(uri: Uri, values: ContentValues?, selection: String?, selectionArgs: Array<out String>?): Int = 0

    private companion object {
        const val CODE_STATUS = 1
        const val CODE_APPS = 2
        const val CODE_APP_RULES = 3
        const val CODE_DOMAIN_RULES = 4
        const val CODE_LOGS = 5
        const val CODE_SIGNATURES = 6

        const val LOG_ROWS = 250
        const val MAX_PAGE = 2000
    }
}
