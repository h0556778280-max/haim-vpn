package com.example.vpn

import com.example.data.model.FilterProvider
import com.example.data.preferences.FirewallSettings
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class ProviderProbeTest {

    private class Fake(
        val netFree: NetFreeReply? = null,
        val issuer: String? = null,
        val portal: String? = null
    ) : ProbeTransport {
        var calls = 0
        override fun netFreeEndpoint(probeUrl: String): NetFreeReply? { calls++; return netFree }
        override fun tlsIssuer(host: String, port: Int): String? { calls++; return issuer }
        override fun portalPage(host: String): String? { calls++; return portal }
    }

    private val settings = FirewallSettings()

    @Test
    fun searchDomainDecidesWithoutAnyNetworkTraffic() {
        val t = Fake()
        assertEquals(FilterProvider.ETROG, ProviderProbe.detect("lan.rimon.local", settings, t).first)
        assertEquals(FilterProvider.NETFREE, ProviderProbe.detect("x.netfree.link", settings, t).first)
        assertEquals(0, t.calls)
    }

    @Test
    fun netFreeByIssuerOrBody() {
        val byIssuer = Fake(netFree = NetFreeReply("h", "CN=NetFree CA", null))
        assertEquals(FilterProvider.NETFREE, ProviderProbe.detect(null, settings, byIssuer).first)
        val byBody = Fake(netFree = NetFreeReply("h", "CN=Other", "{\"isNetFree\":true}"))
        assertEquals(FilterProvider.NETFREE, ProviderProbe.detect(null, settings, byBody).first)
    }

    @Test
    fun tlsIssuerAndPortalDetection() {
        val tls = Fake(issuer = "CN=Netspark Root")
        assertEquals(FilterProvider.ETROG, ProviderProbe.detect(null, settings, tls).first)
        val portal = Fake(portal = "<html>welcome to etrog</html>")
        assertEquals(FilterProvider.ETROG, ProviderProbe.detect(null, settings, portal).first)
    }

    @Test
    fun unrecognisedNetworkIsStandardNeverFiltered() {
        val t = Fake(netFree = NetFreeReply("h", "CN=Let's Encrypt", "ok"), issuer = "CN=GTS", portal = "hello")
        val (provider, _) = ProviderProbe.detect(null, settings, t)
        assertEquals(FilterProvider.STANDARD, provider)
        assertFalse(provider == FilterProvider.UNKNOWN)
    }

    @Test
    fun keywordsAreTrimmedLowercasedAndSplitOnBothSeparators() {
        assertEquals(listOf("a", "b", "c"), ProviderProbe.keywords(" A, b ;C ,, "))
    }
}
