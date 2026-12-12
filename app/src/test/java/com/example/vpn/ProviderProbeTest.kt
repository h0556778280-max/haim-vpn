package com.example.vpn

import com.example.data.model.FilterProvider
import com.example.data.preferences.FirewallSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ProviderProbeTest {

    private class Fake(
        val netFree: NetFreeReply? = null,
        val issuer: String? = null,
        val portal: String? = null
    ) : ProbeTransport {
        var calls = 0
        override fun netFreeEndpoint(probeUrl: String): NetFreeReply? { calls++; return netFree }
        override fun tlsChain(host: String, port: Int): String? { calls++; return issuer }
        override fun portalPage(host: String): String? { calls++; return portal }
    }

    private val settings = FirewallSettings()

    @Test
    fun searchDomainDecidesWithoutAnyNetworkTraffic() {
        val t = Fake()
        assertEquals(FilterProvider.ETROG, ProviderProbe.detect("lan.rimon.local", settings, t).provider)
        assertEquals(FilterProvider.NETFREE, ProviderProbe.detect("x.netfree.link", settings, t).provider)
        assertEquals(0, t.calls)
    }

    @Test
    fun netFreeByIssuerOrBody() {
        val byIssuer = Fake(netFree = NetFreeReply("h", "CN=NetFree CA", null))
        assertEquals(FilterProvider.NETFREE, ProviderProbe.detect(null, settings, byIssuer).provider)
        val byBody = Fake(netFree = NetFreeReply("h", "CN=Other", "{\"isNetFree\":true}"))
        assertEquals(FilterProvider.NETFREE, ProviderProbe.detect(null, settings, byBody).provider)
    }

    @Test
    fun tlsIssuerAndPortalDetection() {
        val tls = Fake(issuer = "CN=Netspark Root")
        assertEquals(FilterProvider.ETROG, ProviderProbe.detect(null, settings, tls).provider)
        val portal = Fake(portal = "<html>welcome to etrog</html>")
        assertEquals(FilterProvider.ETROG, ProviderProbe.detect(null, settings, portal).provider)
    }

    @Test
    fun unrecognisedNetworkIsStandardNeverFiltered() {
        val t = Fake(netFree = NetFreeReply("h", "CN=Let's Encrypt", "ok"), issuer = "CN=GTS", portal = "hello")
        val provider = ProviderProbe.detect(null, settings, t).provider
        assertEquals(FilterProvider.STANDARD, provider)
        assertFalse(provider == FilterProvider.UNKNOWN)
    }

    @Test
    fun keywordsAreTrimmedLowercasedAndSplitOnBothSeparators() {
        assertEquals(listOf("a", "b", "c"), ProviderProbe.keywords(" A, b ;C ,, "))
    }

    @Test
    fun netFreeNamedOnlyInAnIntermediateIsStillRecognised() {
        val t = Fake(issuer = "cn=www.google.com ; cn=gts ca | cn=netfree intermediate ; cn=root")
        assertEquals(FilterProvider.NETFREE, ProviderProbe.detect(null, settings, t).provider)
    }

    @Test
    fun noReachableProbeIsInconclusiveNotStandard() {
        val outcome = ProviderProbe.detect(null, settings, Fake())
        assertFalse(outcome.conclusive)
        assertEquals(FilterProvider.UNKNOWN, outcome.provider)
    }

    @Test
    fun anyReachableCleanProbeIsConclusiveStandard() {
        val outcome = ProviderProbe.detect(null, settings, Fake(issuer = "cn=gts"))
        assertTrue(outcome.conclusive)
        assertEquals(FilterProvider.STANDARD, outcome.provider)
    }

    @Test
    fun secondTlsHostIsCheckedWhenTheFirstIsExempt() {
        class Selective : ProbeTransport {
            override fun netFreeEndpoint(probeUrl: String): NetFreeReply? = null
            override fun tlsChain(host: String, port: Int): String? =
                if (host == "www.google.com") "cn=gts" else "cn=netfree ca"
            override fun portalPage(host: String): String? = null
        }
        assertEquals(FilterProvider.NETFREE, ProviderProbe.detect(null, settings, Selective()).provider)
    }
}
