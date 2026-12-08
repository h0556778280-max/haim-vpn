package com.example.data.preferences

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.Preferences
import androidx.datastore.preferences.core.booleanPreferencesKey
import androidx.datastore.preferences.core.edit
import androidx.datastore.preferences.core.stringPreferencesKey
import androidx.datastore.preferences.preferencesDataStore
import com.example.data.model.AppRuleAction
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.LogGroupingMode
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.map

private val Context.dataStore: DataStore<Preferences> by preferencesDataStore(name = "netwall_settings")

data class FirewallSettings(
    val vpnDesiredEnabled: Boolean = false,
    val defaultNewAppAction: AppRuleAction = AppRuleAction.BLOCK,
    val defaultSystemAppAction: AppRuleAction = AppRuleAction.BLOCK,
    val globalDomainMode: DomainFilterMode = DomainFilterMode.WHITELIST_ONLY,
    val domainMatchMode: DomainMatchMode = DomainMatchMode.FLEXIBLE,
    val logGroupingMode: LogGroupingMode = LogGroupingMode.EXACT,
    val loggingEnabled: Boolean = true,
    val showSystemApps: Boolean = false,
    val autoProbeOnNetworkChange: Boolean = true,
    val netfreeProbeUrl: String = "https://api.internal.netfree.link/user/0",
    val etrogProbeHost: String = "welcome.etrog.net.il",
    val etrogKeywords: String = "etrog,rimon,netspark",
    val manualProviderOverride: FilterProvider? = null,
    val advancedSignatureProtection: Boolean = false
)

class SettingsRepository(private val context: Context) {

    private object Keys {
        val VPN_DESIRED_ENABLED = booleanPreferencesKey("vpn_desired_enabled")
        val DEFAULT_NEW_APP_ACTION = stringPreferencesKey("default_new_app_action")
        val DEFAULT_SYSTEM_APP_ACTION = stringPreferencesKey("default_system_app_action")
        val GLOBAL_DOMAIN_MODE = stringPreferencesKey("global_domain_mode")
        val DOMAIN_MATCH_MODE = stringPreferencesKey("domain_match_mode")
        val LOG_GROUPING_MODE = stringPreferencesKey("log_grouping_mode")
        val LOGGING_ENABLED = booleanPreferencesKey("logging_enabled")
        val SHOW_SYSTEM_APPS = booleanPreferencesKey("show_system_apps")
        val AUTO_PROBE = booleanPreferencesKey("auto_probe")
        val NETFREE_PROBE_URL = stringPreferencesKey("netfree_probe_url")
        val ETROG_PROBE_HOST = stringPreferencesKey("etrog_probe_host")
        val ETROG_KEYWORDS = stringPreferencesKey("etrog_keywords")
        val MANUAL_PROVIDER = stringPreferencesKey("manual_provider")
        val ADVANCED_SIGNATURE_PROTECTION = booleanPreferencesKey("advanced_signature_protection")
    }

    val settingsFlow: Flow<FirewallSettings> = context.dataStore.data.map { prefs ->
        FirewallSettings(
            vpnDesiredEnabled = prefs[Keys.VPN_DESIRED_ENABLED] ?: false,
            defaultNewAppAction = prefs[Keys.DEFAULT_NEW_APP_ACTION]
                ?.let { runCatching { AppRuleAction.valueOf(it) }.getOrNull() }
                ?: AppRuleAction.BLOCK,
            defaultSystemAppAction = prefs[Keys.DEFAULT_SYSTEM_APP_ACTION]
                ?.let { runCatching { AppRuleAction.valueOf(it) }.getOrNull() }
                ?: AppRuleAction.BLOCK,
            globalDomainMode = prefs[Keys.GLOBAL_DOMAIN_MODE]
                ?.let { runCatching { DomainFilterMode.valueOf(it) }.getOrNull() }
                ?.takeIf { it != DomainFilterMode.USE_GLOBAL }
                ?: DomainFilterMode.WHITELIST_ONLY,
            domainMatchMode = prefs[Keys.DOMAIN_MATCH_MODE]
                ?.let { runCatching { DomainMatchMode.valueOf(it) }.getOrNull() }
                ?: DomainMatchMode.FLEXIBLE,
            logGroupingMode = prefs[Keys.LOG_GROUPING_MODE]
                ?.let { runCatching { LogGroupingMode.valueOf(it) }.getOrNull() }
                ?: LogGroupingMode.EXACT,
            loggingEnabled = prefs[Keys.LOGGING_ENABLED] ?: true,
            showSystemApps = prefs[Keys.SHOW_SYSTEM_APPS] ?: false,
            autoProbeOnNetworkChange = prefs[Keys.AUTO_PROBE] ?: true,
            netfreeProbeUrl = prefs[Keys.NETFREE_PROBE_URL]
                ?: "https://api.internal.netfree.link/user/0",
            etrogProbeHost = prefs[Keys.ETROG_PROBE_HOST] ?: "welcome.etrog.net.il",
            etrogKeywords = prefs[Keys.ETROG_KEYWORDS] ?: "etrog,rimon,netspark",
            manualProviderOverride = prefs[Keys.MANUAL_PROVIDER]
                ?.takeIf { it.isNotBlank() }
                ?.let { runCatching { FilterProvider.valueOf(it) }.getOrNull() },
            advancedSignatureProtection = prefs[Keys.ADVANCED_SIGNATURE_PROTECTION] ?: false
        )
    }

    suspend fun setVpnDesiredEnabled(enabled: Boolean) {
        context.dataStore.edit { it[Keys.VPN_DESIRED_ENABLED] = enabled }
    }

    suspend fun setDefaultNewAppAction(action: AppRuleAction) {
        val safe = if (action == AppRuleAction.INHERIT) AppRuleAction.BLOCK else action
        context.dataStore.edit { it[Keys.DEFAULT_NEW_APP_ACTION] = safe.name }
    }

    suspend fun setDefaultSystemAppAction(action: AppRuleAction) {
        val safe = if (action == AppRuleAction.INHERIT) AppRuleAction.BLOCK else action
        context.dataStore.edit { it[Keys.DEFAULT_SYSTEM_APP_ACTION] = safe.name }
    }

    suspend fun setGlobalDomainMode(mode: DomainFilterMode) {
        val safe = if (mode == DomainFilterMode.USE_GLOBAL) DomainFilterMode.WHITELIST_ONLY else mode
        context.dataStore.edit { it[Keys.GLOBAL_DOMAIN_MODE] = safe.name }
    }

    suspend fun setDomainMatchMode(mode: DomainMatchMode) {
        context.dataStore.edit { it[Keys.DOMAIN_MATCH_MODE] = mode.name }
    }

    suspend fun setLogGroupingMode(mode: LogGroupingMode) {
        context.dataStore.edit { it[Keys.LOG_GROUPING_MODE] = mode.name }
    }

    suspend fun setLoggingEnabled(enabled: Boolean) {
        context.dataStore.edit { it[Keys.LOGGING_ENABLED] = enabled }
    }

    suspend fun setShowSystemApps(show: Boolean) {
        context.dataStore.edit { it[Keys.SHOW_SYSTEM_APPS] = show }
    }

    suspend fun setAutoProbeOnNetworkChange(enabled: Boolean) {
        context.dataStore.edit { it[Keys.AUTO_PROBE] = enabled }
    }

    suspend fun setManualProviderOverride(provider: FilterProvider?) {
        context.dataStore.edit {
            if (provider == null) it.remove(Keys.MANUAL_PROVIDER)
            else it[Keys.MANUAL_PROVIDER] = provider.name
        }
    }

    suspend fun setAdvancedSignatureProtection(enabled: Boolean) {
        context.dataStore.edit { it[Keys.ADVANCED_SIGNATURE_PROTECTION] = enabled }
    }

    suspend fun updateProbeConfig(
        netfreeProbeUrl: String,
        etrogProbeHost: String,
        etrogKeywords: String
    ) {
        context.dataStore.edit {
            it[Keys.NETFREE_PROBE_URL] = netfreeProbeUrl.trim().ifEmpty { "https://api.internal.netfree.link/user/0" }
            it[Keys.ETROG_PROBE_HOST] = etrogProbeHost.trim().ifEmpty { "welcome.etrog.net.il" }
            it[Keys.ETROG_KEYWORDS] = etrogKeywords.trim().ifEmpty { "etrog,rimon,netspark" }
        }
    }

    suspend fun applyImportedSettings(settings: FirewallSettings) {
        val safeNewApp = if (settings.defaultNewAppAction == AppRuleAction.INHERIT) {
            AppRuleAction.BLOCK
        } else {
            settings.defaultNewAppAction
        }
        val safeSysApp = if (settings.defaultSystemAppAction == AppRuleAction.INHERIT) {
            AppRuleAction.BLOCK
        } else {
            settings.defaultSystemAppAction
        }
        val safeGlobalDomain = if (settings.globalDomainMode == DomainFilterMode.USE_GLOBAL) {
            DomainFilterMode.WHITELIST_ONLY
        } else {
            settings.globalDomainMode
        }

        context.dataStore.edit { prefs ->
            prefs[Keys.DEFAULT_NEW_APP_ACTION] = safeNewApp.name
            prefs[Keys.DEFAULT_SYSTEM_APP_ACTION] = safeSysApp.name
            prefs[Keys.GLOBAL_DOMAIN_MODE] = safeGlobalDomain.name
            prefs[Keys.DOMAIN_MATCH_MODE] = settings.domainMatchMode.name
            prefs[Keys.LOG_GROUPING_MODE] = settings.logGroupingMode.name
            prefs[Keys.LOGGING_ENABLED] = settings.loggingEnabled
            prefs[Keys.SHOW_SYSTEM_APPS] = settings.showSystemApps
            prefs[Keys.AUTO_PROBE] = settings.autoProbeOnNetworkChange
            prefs[Keys.NETFREE_PROBE_URL] = settings.netfreeProbeUrl.trim()
                .ifEmpty { "https://api.internal.netfree.link/user/0" }
            prefs[Keys.ETROG_PROBE_HOST] = settings.etrogProbeHost.trim()
                .ifEmpty { "welcome.etrog.net.il" }
            prefs[Keys.ETROG_KEYWORDS] = settings.etrogKeywords.trim()
                .ifEmpty { "etrog,rimon,netspark" }
            if (settings.manualProviderOverride == null) {
                prefs.remove(Keys.MANUAL_PROVIDER)
            } else {
                prefs[Keys.MANUAL_PROVIDER] = settings.manualProviderOverride.name
            }
            prefs[Keys.ADVANCED_SIGNATURE_PROTECTION] = settings.advancedSignatureProtection
        }
    }
}
