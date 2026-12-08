package com.example

import com.example.data.backup.FirewallBackupCodec
import com.example.data.db.AppRuleEntity
import com.example.data.db.AppSignatureEntity
import com.example.data.db.DomainRuleEntity
import com.example.data.model.AppRuleAction
import com.example.data.model.ConditionScope
import com.example.data.model.DomainFilterMode
import com.example.data.model.DomainListType
import com.example.data.model.DomainMatchMode
import com.example.data.model.FilterProvider
import com.example.data.model.LogGroupingMode
import com.example.data.preferences.FirewallSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FirewallBackupCodecTest {

    @Test
    fun `encode and decode roundtrips settings, app rules, and domain rules`() {
        val originalSettings = FirewallSettings(
            vpnDesiredEnabled = true,
            defaultNewAppAction = AppRuleAction.ALLOW,
            defaultSystemAppAction = AppRuleAction.BLOCK,
            globalDomainMode = DomainFilterMode.BLACKLIST_ONLY,
            domainMatchMode = DomainMatchMode.EXACT,
            logGroupingMode = LogGroupingMode.FLEXIBLE,
            loggingEnabled = false,
            showSystemApps = true,
            autoProbeOnNetworkChange = false,
            netfreeProbeUrl = "https://custom.netfree.test/probe",
            etrogProbeHost = "custom.etrog.test",
            etrogKeywords = "etrog,custom",
            manualProviderOverride = FilterProvider.NETFREE,
            advancedSignatureProtection = true
        )
        val originalAppRules = listOf(
            AppRuleEntity(
                packageName = "com.android.chrome",
                defaultAction = AppRuleAction.DOMAIN_FILTER,
                wifiAction = AppRuleAction.ALLOW,
                cellularAction = AppRuleAction.BLOCK,
                netfreeAction = AppRuleAction.INHERIT,
                etrogAction = AppRuleAction.DOMAIN_FILTER,
                domainFilterMode = DomainFilterMode.WHITELIST_ONLY,
                updatedAt = 1700000000000L
            )
        )
        val originalDomainRules = listOf(
            DomainRuleEntity(
                id = 99L,
                pattern = "h.s",
                listType = DomainListType.BLACKLIST,
                scope = ConditionScope.WIFI_ONLY,
                matchMode = DomainMatchMode.EXACT,
                packageName = "com.android.chrome",
                enabled = false,
                createdAt = 1700000001000L
            ),
            DomainRuleEntity(
                id = 100L,
                pattern = "*.gov.il",
                listType = DomainListType.WHITELIST,
                scope = ConditionScope.ALWAYS,
                matchMode = DomainMatchMode.FLEXIBLE,
                packageName = null,
                enabled = true,
                createdAt = 1700000002000L
            ),
            DomainRuleEntity(
                id = 101L,
                pattern = "s.h",
                pathPattern = "/gg/rr",
                includeSubpaths = false,
                listType = DomainListType.BLACKLIST,
                scope = ConditionScope.ALWAYS,
                matchMode = DomainMatchMode.EXACT,
                packageName = null,
                enabled = true,
                createdAt = 1700000002500L
            )
        )
        val originalSignatures = listOf(
            AppSignatureEntity(
                packageName = "com.example.ghg",
                signatureSha256 = "A1B2C3D4E5F6",
                recordedAt = 1700000002800L
            )
        )

        val json = FirewallBackupCodec.encode(
            settings = originalSettings,
            appRules = originalAppRules,
            domainRules = originalDomainRules,
            appSignatures = originalSignatures,
            exportedAtMs = 1700000003000L
        )
        val decoded = FirewallBackupCodec.decode(json)

        assertEquals(AppRuleAction.ALLOW, decoded.settings.defaultNewAppAction)
        assertEquals(AppRuleAction.BLOCK, decoded.settings.defaultSystemAppAction)
        assertEquals(DomainFilterMode.BLACKLIST_ONLY, decoded.settings.globalDomainMode)
        assertEquals(DomainMatchMode.EXACT, decoded.settings.domainMatchMode)
        assertEquals(LogGroupingMode.FLEXIBLE, decoded.settings.logGroupingMode)
        assertEquals(false, decoded.settings.loggingEnabled)
        assertEquals(true, decoded.settings.showSystemApps)
        assertEquals(false, decoded.settings.autoProbeOnNetworkChange)
        assertEquals("https://custom.netfree.test/probe", decoded.settings.netfreeProbeUrl)
        assertEquals("custom.etrog.test", decoded.settings.etrogProbeHost)
        assertEquals("etrog,custom", decoded.settings.etrogKeywords)
        assertEquals(FilterProvider.NETFREE, decoded.settings.manualProviderOverride)
        assertEquals(true, decoded.settings.advancedSignatureProtection)

        assertEquals(1, decoded.appRules.size)
        assertEquals("com.android.chrome", decoded.appRules[0].packageName)
        assertEquals(AppRuleAction.DOMAIN_FILTER, decoded.appRules[0].defaultAction)
        assertEquals(AppRuleAction.ALLOW, decoded.appRules[0].wifiAction)
        assertEquals(DomainFilterMode.WHITELIST_ONLY, decoded.appRules[0].domainFilterMode)

        assertEquals(3, decoded.domainRules.size)
        assertEquals("h.s", decoded.domainRules[0].pattern)
        assertNull(decoded.domainRules[0].pathPattern)
        assertEquals(true, decoded.domainRules[0].includeSubpaths)
        assertEquals(DomainMatchMode.EXACT, decoded.domainRules[0].matchMode)
        assertEquals("com.android.chrome", decoded.domainRules[0].packageName)
        assertEquals(false, decoded.domainRules[0].enabled)
        assertEquals("*.gov.il", decoded.domainRules[1].pattern)
        assertEquals(DomainMatchMode.FLEXIBLE, decoded.domainRules[1].matchMode)
        assertNull(decoded.domainRules[1].packageName)
        assertTrue(decoded.domainRules[1].enabled)
        assertEquals("s.h", decoded.domainRules[2].pattern)
        assertEquals("/gg/rr", decoded.domainRules[2].pathPattern)
        assertEquals(false, decoded.domainRules[2].includeSubpaths)

        assertEquals(1, decoded.appSignatures.size)
        assertEquals("com.example.ghg", decoded.appSignatures[0].packageName)
        assertEquals("A1B2C3D4E5F6", decoded.appSignatures[0].signatureSha256)
    }

    @Test(expected = IllegalArgumentException::class)
    fun `decode rejects unrelated json files`() {
        FirewallBackupCodec.decode("""{"format": "other_app", "version": 1}""")
    }
}
