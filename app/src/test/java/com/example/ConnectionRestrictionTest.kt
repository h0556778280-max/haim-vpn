package com.example

import com.example.data.model.AppRuleAction
import com.example.data.model.ConnectionIdentity
import com.example.data.model.KnownConnection
import com.example.data.model.NetworkContext
import com.example.data.model.NetworkTransport
import com.example.data.preferences.FirewallSettings
import com.example.domain.FlowVerdict
import com.example.domain.RuleEvaluator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class ConnectionRestrictionTest {
    private val home = NetworkContext(
        transport = NetworkTransport.WIFI, isConnected = true,
        connectionKey = "wifi:Home", connectionLabel = "Wi-Fi: Home"
    )
    private val cafe = home.copy(connectionKey = "wifi:Cafe", connectionLabel = "Wi-Fi: Cafe")
    private val unknownWifi = home.copy(connectionKey = "", connectionLabel = "Wi-Fi (שם הרשת אינו זמין)")

    private fun evaluator(global: Set<String> = emptySet(), perApp: Map<String, Set<String>> = emptyMap()) =
        RuleEvaluator("own").also {
            it.updateSnapshot(
                FirewallSettings(allowedConnections = global, appAllowedConnections = perApp),
                appRules = listOf(
                    com.example.data.db.AppRuleEntity("a", defaultAction = AppRuleAction.ALLOW),
                    com.example.data.db.AppRuleEntity("b", defaultAction = AppRuleAction.ALLOW)
                ),
                domainRules = emptyList()
            )
        }

    private fun verdict(e: RuleEvaluator, pkg: String, net: NetworkContext) =
        e.evaluate(pkg, null, 443, false, net).verdict

    @Test fun noListMeansNoRestriction() {
        assertEquals(FlowVerdict.ALLOW, verdict(evaluator(), "a", cafe))
        assertNull(RuleEvaluator.connectionBlockReason(emptySet(), unknownWifi))
    }

    @Test fun globalListAllowsOnlyListedConnections() {
        val e = evaluator(global = setOf("wifi:Home"))
        assertEquals(FlowVerdict.ALLOW, verdict(e, "a", home))
        assertEquals(FlowVerdict.BLOCK, verdict(e, "a", cafe))
    }

    @Test fun unidentifiedConnectionFailsClosedWhenRestricted() {
        val e = evaluator(global = setOf("wifi:Home"))
        assertEquals(FlowVerdict.BLOCK, verdict(e, "a", unknownWifi))
        assertNotNull(RuleEvaluator.connectionBlockReason(setOf("wifi:Home"), unknownWifi))
    }

    @Test fun appOwnListReplacesTheGlobalOne() {
        val e = evaluator(global = setOf("wifi:Home"), perApp = mapOf("b" to setOf("wifi:Cafe")))
        assertEquals(FlowVerdict.ALLOW, verdict(e, "a", home))
        assertEquals(FlowVerdict.BLOCK, verdict(e, "a", cafe))
        assertEquals(FlowVerdict.BLOCK, verdict(e, "b", home))
        assertEquals(FlowVerdict.ALLOW, verdict(e, "b", cafe))
    }

    @Test fun anAppCanBeRestrictedWithoutAGlobalList() {
        val e = evaluator(perApp = mapOf("b" to setOf("sim:3")))
        assertEquals(FlowVerdict.ALLOW, verdict(e, "a", cafe))
        assertEquals(FlowVerdict.BLOCK, verdict(e, "b", cafe))
        assertEquals(FlowVerdict.ALLOW, verdict(e, "b", NetworkContext(NetworkTransport.CELLULAR, connectionKey = "sim:3")))
    }

    @Test fun theFirewallItselfIsNeverRestricted() {
        assertEquals(FlowVerdict.ALLOW, verdict(evaluator(global = setOf("wifi:Home")), "own", cafe))
    }

    @Test fun keysAndStorageEncodingRoundTrip() {
        assertEquals("wifi:My \"Net\"", ConnectionIdentity.wifiKey("\"My \"Net\"\""))
        assertNull(ConnectionIdentity.wifiKey("<unknown ssid>"))
        assertNull(ConnectionIdentity.wifiKey("  "))
        assertEquals("sim:5", ConnectionIdentity.simKey(5))
        assertNull(ConnectionIdentity.simKey(-1))
        assertEquals(NetworkTransport.CELLULAR, ConnectionIdentity.transportOf("sim:5"))

        val set = setOf("wifi:a b", "wifi:ש\tx\ny", "sim:2")
        assertEquals(set, ConnectionIdentity.decodeSet(ConnectionIdentity.encodeSet(set)))
        val map = mapOf("com.a" to setOf("wifi:x,y"), "com.b" to setOf("sim:1", "wifi:z"))
        assertEquals(map, ConnectionIdentity.decodeAppMap(ConnectionIdentity.encodeAppMap(map)))
        val known = listOf(KnownConnection("wifi:א", "Wi-Fi: א\nשורה", NetworkTransport.WIFI))
        assertEquals(known, ConnectionIdentity.decodeKnown(ConnectionIdentity.encodeKnown(known)))
        assertEquals(emptySet<String>(), ConnectionIdentity.decodeSet(null))
        assertEquals(emptyMap<String, Set<String>>(), ConnectionIdentity.decodeAppMap("garbage-without-tab"))
    }
}
