package com.example.data

import com.example.data.managed.ManagedConfig
import com.example.data.model.AppRuleAction
import com.example.data.model.DomainFilterMode
import com.example.data.preferences.FirewallSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ManagedConfigTest {

    private fun parse(vararg pairs: Pair<String, Any?>) = ManagedConfig.parse(mapOf(*pairs)::get)

    @Test
    fun `no restrictions means nothing is managed`() {
        val config = parse()
        assertTrue(config.isEmpty)
        assertTrue(config.invalidKeys.isEmpty())
        assertEquals(FirewallSettings(), config.applyTo(FirewallSettings()))
    }

    @Test
    fun `valid values are parsed case insensitively`() {
        val config = parse(
            "default_new_app_action" to "block",
            "default_system_app_action" to " DOMAIN_FILTER ",
            "global_domain_mode" to "Blacklist_Only",
            "logging_enabled" to false
        )
        assertEquals(AppRuleAction.BLOCK, config.defaultNewAppAction)
        assertEquals(AppRuleAction.DOMAIN_FILTER, config.defaultSystemAppAction)
        assertEquals(DomainFilterMode.BLACKLIST_ONLY, config.globalDomainMode)
        assertEquals(false, config.loggingEnabled)
        assertTrue(config.invalidKeys.isEmpty())
    }

    @Test
    fun `values this app does not accept are ignored and reported by key only`() {
        val config = parse(
            "default_new_app_action" to "INHERIT",      // not a valid top-level action
            "default_system_app_action" to "bogus",
            "global_domain_mode" to "USE_GLOBAL",        // cannot refer to itself
            "logging_enabled" to "maybe"
        )
        assertTrue(config.isEmpty)
        assertEquals(
            listOf("default_new_app_action", "default_system_app_action", "global_domain_mode", "logging_enabled"),
            config.invalidKeys
        )
    }

    @Test
    fun `wrong types never throw`() {
        val config = parse("default_new_app_action" to 5, "logging_enabled" to 3.5, "global_domain_mode" to listOf("x"))
        assertTrue(config.isEmpty)
        assertEquals(3, config.invalidKeys.size)
    }

    @Test
    fun `empty choice and string booleans`() {
        assertNull(parse("default_new_app_action" to "").defaultNewAppAction)
        assertTrue(parse("default_new_app_action" to "").invalidKeys.isEmpty())
        assertEquals(true, parse("logging_enabled" to "TRUE").loggingEnabled)
        assertEquals(false, parse("logging_enabled" to "false").loggingEnabled)
    }

    @Test
    fun `managed values win over the users settings and unmanaged ones stay`() {
        val user = FirewallSettings(
            defaultNewAppAction = AppRuleAction.ALLOW,
            defaultSystemAppAction = AppRuleAction.ALLOW,
            globalDomainMode = DomainFilterMode.BLACKLIST_ONLY,
            loggingEnabled = false,
            showSystemApps = true
        )
        val applied = parse("default_new_app_action" to "BLOCK", "logging_enabled" to true).applyTo(user)
        assertEquals(AppRuleAction.BLOCK, applied.defaultNewAppAction)
        assertEquals(true, applied.loggingEnabled)
        // not managed: the user's value is kept
        assertEquals(AppRuleAction.ALLOW, applied.defaultSystemAppAction)
        assertEquals(DomainFilterMode.BLACKLIST_ONLY, applied.globalDomainMode)
        assertEquals(true, applied.showSystemApps)
    }
}
