package com.example.ipc

import android.net.Uri
import android.os.Bundle
import com.example.AppContainer
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.ConnectionIdentity
import com.example.data.model.DomainFilterMode
import com.example.data.model.KnownConnection
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.LogGroupingMode

/** Typed access to a command's arguments and result bundle. */
internal class CommandScope(
    val container: AppContainer,
    val extras: Bundle?,
    val result: Bundle
) {
    inline fun <reified E : Enum<E>> enumArg(key: String): E? {
        val raw = extras?.getString(key)?.takeIf { it.isNotBlank() } ?: return null
        return runCatching { enumValueOf<E>(raw) }.getOrNull()
    }

    fun string(key: String): String? = extras?.getString(key)
    fun bool(key: String, default: Boolean): Boolean = extras?.getBoolean(key, default) ?: default

    /** A non-negative row id, or null when absent. */
    fun id(): Long? = (extras?.getLong(FirewallIpcContract.KEY_ID, -1L) ?: -1L).takeIf { it >= 0L }

    fun fail(message: String): Nothing = throw IllegalArgumentException(message)
}

/** A provider `call` method: the tables it changes (listeners are notified afterwards) and its body. */
internal class ProviderCommand(
    val touches: List<Uri>,
    val run: suspend CommandScope.() -> Unit
)

internal object ProviderCommands {
    private val status = listOf(FirewallIpcContract.URI_STATUS)
    private val apps = listOf(FirewallIpcContract.URI_APPS)
    private val appRules = listOf(FirewallIpcContract.URI_APP_RULES)
    private val domainRules = listOf(FirewallIpcContract.URI_DOMAIN_RULES)
    private val appAndDomainRules = appRules + domainRules
    private val logs = listOf(FirewallIpcContract.URI_LOGS)

    private fun command(touches: List<Uri>, run: suspend CommandScope.() -> Unit) = ProviderCommand(touches, run)

    val all: Map<String, ProviderCommand> = mapOf(
        FirewallIpcContract.METHOD_TRIGGER_PROBE to command(status) {
            container.networkDetector.triggerManualProbe()
        },
        FirewallIpcContract.METHOD_REFRESH_APPS to command(apps) {
            container.repository.refreshInstalledApps(reconcileSignatures = false)
        },

        // ---- Global settings
        FirewallIpcContract.METHOD_SET_DEFAULT_NEW_APP_ACTION to command(status) {
            enumArg<AppRuleAction>(FirewallIpcContract.KEY_ACTION)?.let { container.settingsRepository.setDefaultNewAppAction(it) }
        },
        FirewallIpcContract.METHOD_SET_DEFAULT_SYSTEM_APP_ACTION to command(status) {
            enumArg<AppRuleAction>(FirewallIpcContract.KEY_ACTION)?.let { container.settingsRepository.setDefaultSystemAppAction(it) }
        },
        FirewallIpcContract.METHOD_SET_GLOBAL_DOMAIN_MODE to command(status) {
            enumArg<DomainFilterMode>(FirewallIpcContract.KEY_MODE)?.let { container.settingsRepository.setGlobalDomainMode(it) }
        },
        FirewallIpcContract.METHOD_SET_DOMAIN_MATCH_MODE to command(status) {
            enumArg<DomainMatchMode>(FirewallIpcContract.KEY_MODE)?.let { container.settingsRepository.setDomainMatchMode(it) }
        },
        FirewallIpcContract.METHOD_SET_LOG_GROUPING_MODE to command(status) {
            enumArg<LogGroupingMode>(FirewallIpcContract.KEY_MODE)?.let { container.settingsRepository.setLogGroupingMode(it) }
        },
        FirewallIpcContract.METHOD_SET_LOGGING_ENABLED to command(status) {
            container.settingsRepository.setLoggingEnabled(bool(FirewallIpcContract.KEY_ENABLED, true))
        },
        FirewallIpcContract.METHOD_SET_SHOW_SYSTEM_APPS to command(status) {
            container.settingsRepository.setShowSystemApps(bool(FirewallIpcContract.KEY_ENABLED, false))
        },
        FirewallIpcContract.METHOD_SET_AUTO_PROBE to command(status) {
            container.settingsRepository.setAutoProbeOnNetworkChange(bool(FirewallIpcContract.KEY_ENABLED, true))
        },
        FirewallIpcContract.METHOD_SET_MANUAL_PROVIDER to command(status) {
            container.settingsRepository.setManualProviderOverride(enumArg<FilterProvider>(FirewallIpcContract.KEY_PROVIDER))
        },
        FirewallIpcContract.METHOD_UPDATE_PROBE_CONFIG to command(status) {
            container.settingsRepository.updateProbeConfig(
                string(FirewallIpcContract.KEY_NETFREE_URL).orEmpty(),
                string(FirewallIpcContract.KEY_ETROG_HOST).orEmpty(),
                string(FirewallIpcContract.KEY_ETROG_KEYWORDS).orEmpty()
            )
        },
        FirewallIpcContract.METHOD_SET_ADVANCED_SIGNATURE_PROTECTION to command(
            status + listOf(FirewallIpcContract.URI_SIGNATURES) + appAndDomainRules
        ) {
            container.repository.setAdvancedSignatureProtection(bool(FirewallIpcContract.KEY_ENABLED, false))
        },

        // ---- Per-app rules
        FirewallIpcContract.METHOD_SET_APP_DEFAULT_ACTION to command(appRules) {
            val pkg = string(FirewallIpcContract.KEY_PACKAGE_NAME)
            val action = enumArg<AppRuleAction>(FirewallIpcContract.KEY_ACTION)
            if (!pkg.isNullOrBlank() && action != null) container.repository.setAppDefaultAction(pkg, action)
        },
        FirewallIpcContract.METHOD_UPDATE_APP_RULE_FIELDS to command(appRules) {
            val pkg = string(FirewallIpcContract.KEY_PACKAGE_NAME)
            if (!pkg.isNullOrBlank()) {
                container.repository.updateAppRuleFields(
                    packageName = pkg,
                    defaultAction = enumArg(FirewallIpcContract.KEY_DEFAULT_ACTION),
                    wifiAction = enumArg(FirewallIpcContract.KEY_WIFI_ACTION),
                    cellularAction = enumArg(FirewallIpcContract.KEY_CELLULAR_ACTION),
                    netfreeAction = enumArg(FirewallIpcContract.KEY_NETFREE_ACTION),
                    etrogAction = enumArg(FirewallIpcContract.KEY_ETROG_ACTION),
                    domainFilterMode = enumArg(FirewallIpcContract.KEY_DOMAIN_FILTER_MODE)
                )
            }
        },
        FirewallIpcContract.METHOD_APPLY_ALL_SYSTEM_APPS to command(appRules + status) {
            enumArg<AppRuleAction>(FirewallIpcContract.KEY_ACTION)?.let { container.repository.applyActionToAllSystemApps(it) }
        },
        FirewallIpcContract.METHOD_REFRESH_SIGNATURES to command(
            appAndDomainRules + listOf(FirewallIpcContract.URI_SIGNATURES)
        ) {
            container.repository.refreshAllSignatures()
        },
        FirewallIpcContract.METHOD_RESET_APP_RULE to command(
            appAndDomainRules + listOf(FirewallIpcContract.URI_SIGNATURES)
        ) {
            string(FirewallIpcContract.KEY_PACKAGE_NAME)?.takeIf { it.isNotBlank() }
                ?.let { container.repository.resetAppToDefault(it) }
        },
        FirewallIpcContract.METHOD_SET_ALLOWED_CONNECTIONS to command(status) {
            container.settingsRepository.setAllowedConnections(
                ConnectionIdentity.decodeSet(string(FirewallIpcContract.KEY_CONNECTIONS))
            )
        },
        FirewallIpcContract.METHOD_SET_APP_ALLOWED_CONNECTIONS to command(status) {
            val pkg = string(FirewallIpcContract.KEY_PACKAGE_NAME)
            if (!pkg.isNullOrBlank()) {
                container.settingsRepository.setAppAllowedConnections(
                    pkg, ConnectionIdentity.decodeSet(string(FirewallIpcContract.KEY_CONNECTIONS))
                )
            }
        },
        FirewallIpcContract.METHOD_ADD_KNOWN_CONNECTION to command(status) {
            val key = string(FirewallIpcContract.KEY_CONNECTION_KEY)?.trim().orEmpty()
            // Only well-formed identifiers can be added by hand (a Wi-Fi name); SIMs are learned from the device.
            if (key.startsWith("wifi:") && key.length > "wifi:".length) {
                val label = string(FirewallIpcContract.KEY_CONNECTION_LABEL)?.trim().orEmpty()
                    .ifBlank { ConnectionIdentity.fallbackLabel(key) }
                container.settingsRepository.rememberConnection(
                    KnownConnection(key, label, com.example.data.model.NetworkTransport.WIFI)
                )
            }
        },
        FirewallIpcContract.METHOD_FORGET_CONNECTION to command(status) {
            string(FirewallIpcContract.KEY_CONNECTION_KEY)?.takeIf { it.isNotBlank() }
                ?.let { container.settingsRepository.forgetConnection(it) }
        },
        FirewallIpcContract.METHOD_RESET_SYSTEM_APPS to command(appRules + status) {
            container.repository.resetSystemAppsToDefault(
                enumArg<AppRuleAction>(FirewallIpcContract.KEY_ACTION) ?: AppRuleAction.BLOCK
            )
        },

        // ---- Domain rules
        FirewallIpcContract.METHOD_ADD_DOMAIN_RULE to command(appAndDomainRules) {
            val added = container.repository.addDomainRule(
                rawPattern = string(FirewallIpcContract.KEY_PATTERN).orEmpty(),
                listType = enumArg<DomainListType>(FirewallIpcContract.KEY_LIST_TYPE) ?: DomainListType.BLACKLIST,
                scope = enumArg<ConditionScope>(FirewallIpcContract.KEY_SCOPE) ?: ConditionScope.ALWAYS,
                matchMode = enumArg<DomainMatchMode>(FirewallIpcContract.KEY_MATCH_MODE) ?: DomainMatchMode.FLEXIBLE,
                packageName = string(FirewallIpcContract.KEY_PACKAGE_NAME),
                includeSubpaths = bool(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, true)
            )
            result.putBoolean(FirewallIpcContract.KEY_OK, added)
        },
        FirewallIpcContract.METHOD_ADD_DOMAIN_RULES_BULK to command(appAndDomainRules) {
            val count = container.repository.addDomainRulesBulk(
                rawLines = string(FirewallIpcContract.KEY_RAW_LINES).orEmpty(),
                listType = enumArg<DomainListType>(FirewallIpcContract.KEY_LIST_TYPE) ?: DomainListType.BLACKLIST,
                scope = enumArg<ConditionScope>(FirewallIpcContract.KEY_SCOPE) ?: ConditionScope.ALWAYS,
                matchMode = enumArg<DomainMatchMode>(FirewallIpcContract.KEY_MATCH_MODE) ?: DomainMatchMode.FLEXIBLE,
                packageName = string(FirewallIpcContract.KEY_PACKAGE_NAME),
                includeSubpaths = bool(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, true)
            )
            result.putInt(FirewallIpcContract.KEY_ADDED_COUNT, count)
        },
        FirewallIpcContract.METHOD_SET_DOMAIN_RULE_ENABLED to command(domainRules) {
            id()?.let { container.repository.setDomainRuleEnabled(it, bool(FirewallIpcContract.KEY_ENABLED, true)) }
        },
        FirewallIpcContract.METHOD_SET_DOMAIN_RULE_MATCH_MODE to command(domainRules) {
            val id = id()
            val mode = enumArg<DomainMatchMode>(FirewallIpcContract.KEY_MATCH_MODE)
            if (id != null && mode != null) container.repository.setDomainRuleMatchMode(id, mode)
        },
        FirewallIpcContract.METHOD_SET_DOMAIN_RULE_INCLUDE_SUBPATHS to command(domainRules) {
            id()?.let { container.repository.setDomainRuleIncludeSubpaths(it, bool(FirewallIpcContract.KEY_INCLUDE_SUBPATHS, true)) }
        },
        FirewallIpcContract.METHOD_DELETE_DOMAIN_RULE to command(domainRules) {
            id()?.let { container.repository.deleteDomainRule(it) }
        },

        // ---- Logs, backup, certificate
        FirewallIpcContract.METHOD_CLEAR_LOGS to command(logs) {
            container.repository.clearLogs()
        },
        FirewallIpcContract.METHOD_EXPORT_BACKUP to command(emptyList()) {
            result.putString(FirewallIpcContract.KEY_BACKUP_JSON, container.repository.exportBackupJson())
        },
        FirewallIpcContract.METHOD_IMPORT_BACKUP to command(status + appAndDomainRules) {
            val json = string(FirewallIpcContract.KEY_BACKUP_JSON).orEmpty()
            if (json.isBlank()) fail("קובץ הגיבוי ריק")
            val imported = container.repository.importBackupJson(json)
            result.putInt(FirewallIpcContract.KEY_APP_RULES_COUNT, imported.appRulesCount)
            result.putInt(FirewallIpcContract.KEY_DOMAIN_RULES_COUNT, imported.domainRulesCount)
        },
        FirewallIpcContract.METHOD_GET_CA_CERT to command(status) {
            result.putByteArray(FirewallIpcContract.KEY_CERT_BYTES, container.localCaManager.exportCaCertificateDer())
            result.putBoolean(FirewallIpcContract.KEY_CA_INSTALLED, container.networkDetector.refreshCaCertStatus())
        }
    )
}
