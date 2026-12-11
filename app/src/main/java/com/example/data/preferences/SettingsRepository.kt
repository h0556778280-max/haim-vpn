package com.example.data.preferences

import android.content.Context
import androidx.datastore.core.DataStore
import androidx.datastore.preferences.core.MutablePreferences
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

    private companion object {
        const val DEFAULT_NETFREE_URL = "https://api.internal.netfree.link/user/0"
        const val DEFAULT_ETROG_HOST = "welcome.etrog.net.il"
        const val DEFAULT_ETROG_KEYWORDS = "etrog,rimon,netspark"

        /** Stored actions must never be INHERIT at the top level: fall back to BLOCK (default-deny). */
        fun concrete(action: AppRuleAction) = if (action == AppRuleAction.INHERIT) AppRuleAction.BLOCK else action

        /** The global domain mode cannot refer to itself: fall back to whitelist-only (default-deny). */
        fun concrete(mode: DomainFilterMode) =
            if (mode == DomainFilterMode.USE_GLOBAL) DomainFilterMode.WHITELIST_ONLY else mode
    }

    private inline fun <reified E : Enum<E>> Preferences.enum(key: Preferences.Key<String>): E? =
        this[key]?.let { name -> enumValues<E>().firstOrNull { it.name == name } }

    val settingsFlow: Flow<FirewallSettings> = context.dataStore.data.map { p ->
        FirewallSettings(
            vpnDesiredEnabled = p[Keys.VPN_DESIRED_ENABLED] ?: false,
            defaultNewAppAction = p.enum<AppRuleAction>(Keys.DEFAULT_NEW_APP_ACTION) ?: AppRuleAction.BLOCK,
            defaultSystemAppAction = p.enum<AppRuleAction>(Keys.DEFAULT_SYSTEM_APP_ACTION) ?: AppRuleAction.BLOCK,
            globalDomainMode = p.enum<DomainFilterMode>(Keys.GLOBAL_DOMAIN_MODE)
                ?.takeIf { it != DomainFilterMode.USE_GLOBAL }
                ?: DomainFilterMode.WHITELIST_ONLY,
            domainMatchMode = p.enum<DomainMatchMode>(Keys.DOMAIN_MATCH_MODE) ?: DomainMatchMode.FLEXIBLE,
            logGroupingMode = p.enum<LogGroupingMode>(Keys.LOG_GROUPING_MODE) ?: LogGroupingMode.EXACT,
            loggingEnabled = p[Keys.LOGGING_ENABLED] ?: true,
            showSystemApps = p[Keys.SHOW_SYSTEM_APPS] ?: false,
            autoProbeOnNetworkChange = p[Keys.AUTO_PROBE] ?: true,
            netfreeProbeUrl = p[Keys.NETFREE_PROBE_URL] ?: DEFAULT_NETFREE_URL,
            etrogProbeHost = p[Keys.ETROG_PROBE_HOST] ?: DEFAULT_ETROG_HOST,
            etrogKeywords = p[Keys.ETROG_KEYWORDS] ?: DEFAULT_ETROG_KEYWORDS,
            manualProviderOverride = p.enum<FilterProvider>(Keys.MANUAL_PROVIDER),
            advancedSignatureProtection = p[Keys.ADVANCED_SIGNATURE_PROTECTION] ?: false
        )
    }

    private suspend fun edit(block: (MutablePreferences) -> Unit) {
        context.dataStore.edit { block(it) }
    }

    suspend fun setVpnDesiredEnabled(enabled: Boolean) = edit { it[Keys.VPN_DESIRED_ENABLED] = enabled }

    suspend fun setDefaultNewAppAction(action: AppRuleAction) =
        edit { it[Keys.DEFAULT_NEW_APP_ACTION] = concrete(action).name }

    suspend fun setDefaultSystemAppAction(action: AppRuleAction) =
        edit { it[Keys.DEFAULT_SYSTEM_APP_ACTION] = concrete(action).name }

    suspend fun setGlobalDomainMode(mode: DomainFilterMode) =
        edit { it[Keys.GLOBAL_DOMAIN_MODE] = concrete(mode).name }

    suspend fun setDomainMatchMode(mode: DomainMatchMode) = edit { it[Keys.DOMAIN_MATCH_MODE] = mode.name }

    suspend fun setLogGroupingMode(mode: LogGroupingMode) = edit { it[Keys.LOG_GROUPING_MODE] = mode.name }

    suspend fun setLoggingEnabled(enabled: Boolean) = edit { it[Keys.LOGGING_ENABLED] = enabled }

    suspend fun setShowSystemApps(show: Boolean) = edit { it[Keys.SHOW_SYSTEM_APPS] = show }

    suspend fun setAutoProbeOnNetworkChange(enabled: Boolean) = edit { it[Keys.AUTO_PROBE] = enabled }

    suspend fun setManualProviderOverride(provider: FilterProvider?) = edit { putProvider(it, provider) }

    suspend fun setAdvancedSignatureProtection(enabled: Boolean) =
        edit { it[Keys.ADVANCED_SIGNATURE_PROTECTION] = enabled }

    suspend fun updateProbeConfig(netfreeProbeUrl: String, etrogProbeHost: String, etrogKeywords: String) =
        edit { putProbeConfig(it, netfreeProbeUrl, etrogProbeHost, etrogKeywords) }

    suspend fun applyImportedSettings(settings: FirewallSettings) = edit { p ->
        p[Keys.DEFAULT_NEW_APP_ACTION] = concrete(settings.defaultNewAppAction).name
        p[Keys.DEFAULT_SYSTEM_APP_ACTION] = concrete(settings.defaultSystemAppAction).name
        p[Keys.GLOBAL_DOMAIN_MODE] = concrete(settings.globalDomainMode).name
        p[Keys.DOMAIN_MATCH_MODE] = settings.domainMatchMode.name
        p[Keys.LOG_GROUPING_MODE] = settings.logGroupingMode.name
        p[Keys.LOGGING_ENABLED] = settings.loggingEnabled
        p[Keys.SHOW_SYSTEM_APPS] = settings.showSystemApps
        p[Keys.AUTO_PROBE] = settings.autoProbeOnNetworkChange
        putProbeConfig(p, settings.netfreeProbeUrl, settings.etrogProbeHost, settings.etrogKeywords)
        putProvider(p, settings.manualProviderOverride)
        p[Keys.ADVANCED_SIGNATURE_PROTECTION] = settings.advancedSignatureProtection
    }

    private fun putProvider(p: MutablePreferences, provider: FilterProvider?) {
        if (provider == null) p.remove(Keys.MANUAL_PROVIDER) else p[Keys.MANUAL_PROVIDER] = provider.name
    }

    private fun putProbeConfig(p: MutablePreferences, netfreeUrl: String, etrogHost: String, keywords: String) {
        p[Keys.NETFREE_PROBE_URL] = netfreeUrl.trim().ifEmpty { DEFAULT_NETFREE_URL }
        p[Keys.ETROG_PROBE_HOST] = etrogHost.trim().ifEmpty { DEFAULT_ETROG_HOST }
        p[Keys.ETROG_KEYWORDS] = keywords.trim().ifEmpty { DEFAULT_ETROG_KEYWORDS }
    }
}
