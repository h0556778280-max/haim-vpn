package com.example

import com.example.data.backup.FirewallBackupCodec
import com.example.data.model.AppRuleAction
import com.example.data.model.DomainFilterMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.fail
import org.junit.Test

class BackupCodecRobustnessTest {

    private fun file(body: String) =
        """{"format":"netwall_backup","version":1,"settings":{$body},"appRules":[],"domainRules":[]}"""

    @Test
    fun unsafeOrUnknownValuesFallBackToDefaultDeny() {
        val p = FirewallBackupCodec.decode(
            file(
                """"defaultNewAppAction":"INHERIT","defaultSystemAppAction":"NOPE",""" +
                    """"globalDomainMode":"USE_GLOBAL","manualProviderOverride":"???""""
            )
        )
        assertEquals(AppRuleAction.BLOCK, p.settings.defaultNewAppAction)
        assertEquals(AppRuleAction.BLOCK, p.settings.defaultSystemAppAction)
        assertEquals(DomainFilterMode.WHITELIST_ONLY, p.settings.globalDomainMode)
        assertNull(p.settings.manualProviderOverride)
    }

    @Test
    fun restoredBackupNeverTurnsTheVpnOnByItself() {
        val p = FirewallBackupCodec.decode(file(""""vpnDesiredEnabled":true"""))
        assertEquals(false, p.settings.vpnDesiredEnabled)
    }

    @Test
    fun duplicatesAndBlankEntriesAreDropped() {
        val json = """{"format":"netwall_backup","version":1,"settings":{},
            "appRules":[{"packageName":"a"},{"packageName":"a","defaultAction":"ALLOW"},{"packageName":" "},5],
            "domainRules":[{"pattern":"https://X.com/p/"},{"pattern":""},{"pattern":"y.com","pathPattern":"/q?z"}],
            "appSignatures":[{"packageName":"a","signatureSha256":"ab"},{"packageName":"a","signatureSha256":"cd"},{"packageName":"b"}]}"""
        val p = FirewallBackupCodec.decode(json)
        assertEquals(1, p.appRules.size)
        assertEquals(AppRuleAction.BLOCK, p.appRules[0].defaultAction)
        assertEquals(listOf("x.com" to "/p", "y.com" to "/q"), p.domainRules.map { it.pattern to it.pathPattern })
        assertEquals(listOf("AB"), p.appSignatures.map { it.signatureSha256 })
    }

    @Test
    fun hostileFilesAreRejectedWithAMessageNotACrash() {
        val deep = "[".repeat(5000)
        for (bad in listOf("", "[]", "{", deep, """{"format":"other","version":1,"settings":{}}""",
            """{"format":"netwall_backup","version":0,"settings":{}}""",
            """{"format":"netwall_backup","version":1}""")) {
            try {
                FirewallBackupCodec.decode(bad)
                fail("accepted: ${bad.take(20)}")
            } catch (_: IllegalArgumentException) {
            }
        }
    }
}
