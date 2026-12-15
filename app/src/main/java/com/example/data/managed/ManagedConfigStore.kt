package com.example.data.managed

import android.content.Context
import android.content.RestrictionsManager
import android.os.Bundle
import com.example.data.model.AppRuleAction
import com.example.data.model.DomainFilterMode
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

/**
 * Holds the current managed configuration. The last value is persisted, so a system-initiated start
 * (Always-On at boot, no UI) already has the admin's policy before the live restrictions are read.
 */
class ManagedConfigStore(private val context: Context) {

    private val prefs = context.getSharedPreferences(PREFS, Context.MODE_PRIVATE)
    private val _config = MutableStateFlow(load())
    val config: StateFlow<ManagedConfig> = _config.asStateFlow()

    /** Re-reads the live restrictions, persists them and publishes them. Never throws. */
    fun refresh() {
        val live = runCatching {
            val restrictions: Bundle? = context.getSystemService(RestrictionsManager::class.java)?.applicationRestrictions
            @Suppress("DEPRECATION")
            ManagedConfig.parse { key -> restrictions?.get(key) }
        }.getOrNull() ?: return // could not read: keep what we had
        persist(live)
        _config.value = live
    }

    private fun persist(config: ManagedConfig) {
        prefs.edit()
            .putNullableString(ManagedConfig.KEY_DEFAULT_NEW_APP_ACTION, config.defaultNewAppAction?.name)
            .putNullableString(ManagedConfig.KEY_DEFAULT_SYSTEM_APP_ACTION, config.defaultSystemAppAction?.name)
            .putNullableString(ManagedConfig.KEY_GLOBAL_DOMAIN_MODE, config.globalDomainMode?.name)
            .putNullableString(ManagedConfig.KEY_LOGGING_ENABLED, config.loggingEnabled?.toString())
            .putString(INVALID_KEYS, config.invalidKeys.joinToString(","))
            .apply()
    }

    private fun load(): ManagedConfig = runCatching {
        ManagedConfig(
            defaultNewAppAction = prefs.getString(ManagedConfig.KEY_DEFAULT_NEW_APP_ACTION, null)?.let(::actionOrNull),
            defaultSystemAppAction = prefs.getString(ManagedConfig.KEY_DEFAULT_SYSTEM_APP_ACTION, null)?.let(::actionOrNull),
            globalDomainMode = prefs.getString(ManagedConfig.KEY_GLOBAL_DOMAIN_MODE, null)?.let { name ->
                DomainFilterMode.values().firstOrNull { it.name == name }
            },
            loggingEnabled = prefs.getString(ManagedConfig.KEY_LOGGING_ENABLED, null)?.toBooleanStrictOrNull(),
            invalidKeys = prefs.getString(INVALID_KEYS, "").orEmpty().split(',').filter { it.isNotBlank() }
        )
    }.getOrDefault(ManagedConfig())

    private fun actionOrNull(name: String) = AppRuleAction.values().firstOrNull { it.name == name }

    private fun android.content.SharedPreferences.Editor.putNullableString(key: String, value: String?) =
        if (value == null) remove(key) else putString(key, value)

    private companion object {
        const val PREFS = "netwall_managed_config"
        const val INVALID_KEYS = "invalid_keys"
    }
}
