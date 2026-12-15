package com.example.data.managed

import com.example.data.model.AppRuleAction
import com.example.data.model.DomainFilterMode
import com.example.data.preferences.FirewallSettings

/**
 * Policy pushed by a device administrator (DPC / MDM) as managed configuration (app restrictions).
 * A null field means "the admin did not set it": the user's own setting stays in charge.
 * Managed values take precedence over the user's settings; invalid values are ignored and reported.
 */
data class ManagedConfig(
    val defaultNewAppAction: AppRuleAction? = null,
    val defaultSystemAppAction: AppRuleAction? = null,
    val globalDomainMode: DomainFilterMode? = null,
    val loggingEnabled: Boolean? = null,
    /** Keys that were present but held a value this app does not accept. Never contains the values. */
    val invalidKeys: List<String> = emptyList()
) {
    val isEmpty: Boolean
        get() = defaultNewAppAction == null && defaultSystemAppAction == null &&
            globalDomainMode == null && loggingEnabled == null

    fun applyTo(settings: FirewallSettings): FirewallSettings = settings.copy(
        defaultNewAppAction = defaultNewAppAction ?: settings.defaultNewAppAction,
        defaultSystemAppAction = defaultSystemAppAction ?: settings.defaultSystemAppAction,
        globalDomainMode = globalDomainMode ?: settings.globalDomainMode,
        loggingEnabled = loggingEnabled ?: settings.loggingEnabled
    )

    companion object {
        const val KEY_DEFAULT_NEW_APP_ACTION = "default_new_app_action"
        const val KEY_DEFAULT_SYSTEM_APP_ACTION = "default_system_app_action"
        const val KEY_GLOBAL_DOMAIN_MODE = "global_domain_mode"
        const val KEY_LOGGING_ENABLED = "logging_enabled"

        private val TOP_LEVEL_ACTIONS = setOf(AppRuleAction.ALLOW, AppRuleAction.BLOCK, AppRuleAction.DOMAIN_FILTER)
        private val GLOBAL_MODES = setOf(DomainFilterMode.BLACKLIST_ONLY, DomainFilterMode.WHITELIST_ONLY)

        /**
         * Parses restrictions given as a key lookup (a Bundle's `get`). Never throws: an unreadable or
         * unacceptable value counts as invalid and the key is left unmanaged.
         */
        fun parse(get: (String) -> Any?): ManagedConfig {
            val invalid = ArrayList<String>()

            fun <E : Enum<E>> choice(key: String, allowed: Set<E>, values: Array<E>): E? {
                val raw = get(key) ?: return null
                if (raw !is String) { invalid += key; return null }
                val text = raw.trim()
                if (text.isEmpty()) return null // an empty choice means "not managed"
                val value = values.firstOrNull { it.name.equals(text, ignoreCase = true) }
                if (value == null || value !in allowed) invalid += key
                return value?.takeIf { it in allowed }
            }

            fun flag(key: String): Boolean? {
                return when (val raw = get(key)) {
                    null -> null
                    is Boolean -> raw
                    is String -> when (raw.trim().lowercase()) {
                        "true" -> true
                        "false" -> false
                        "" -> null
                        else -> { invalid += key; null }
                    }
                    else -> { invalid += key; null }
                }
            }

            return ManagedConfig(
                defaultNewAppAction = choice(KEY_DEFAULT_NEW_APP_ACTION, TOP_LEVEL_ACTIONS, AppRuleAction.values()),
                defaultSystemAppAction = choice(KEY_DEFAULT_SYSTEM_APP_ACTION, TOP_LEVEL_ACTIONS, AppRuleAction.values()),
                globalDomainMode = choice(KEY_GLOBAL_DOMAIN_MODE, GLOBAL_MODES, DomainFilterMode.values()),
                loggingEnabled = flag(KEY_LOGGING_ENABLED),
                invalidKeys = invalid
            )
        }
    }
}
