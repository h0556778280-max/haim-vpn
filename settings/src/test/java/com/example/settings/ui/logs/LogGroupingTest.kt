package com.example.settings.ui.logs

import com.example.settings.model.ConnectionLogEntity
import com.example.settings.model.FilterProvider
import com.example.settings.model.LogGroupingMode
import com.example.settings.model.NetworkTransport
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Test

class LogGroupingTest {

    private var nextId = 1L

    private fun log(
        domain: String?,
        ip: String = "1.2.3.4",
        pkg: String = "app.x",
        port: Int = 443,
        allowed: Boolean = true
    ) = ConnectionLogEntity(
        id = nextId++, uid = 1, packageName = pkg, appLabel = pkg, destinationIp = ip, destinationPort = port,
        protocol = "TCP", domain = domain, allowed = allowed, reason = "",
        transport = NetworkTransport.UNKNOWN, provider = FilterProvider.UNKNOWN
    )

    @Test
    fun baseDomainHandlesPublicSuffixesIpsAndMissingHosts() {
        assertEquals("example.com", LogGrouping.baseDomainOrIp("a.b.Example.com.", "9.9.9.9"))
        assertEquals("example.co.il", LogGrouping.baseDomainOrIp("www.example.co.il", "9.9.9.9"))
        assertEquals("example.com", LogGrouping.baseDomainOrIp("example.com", "9.9.9.9"))
        assertEquals("8.8.8.8", LogGrouping.baseDomainOrIp("8.8.8.8", "1.1.1.1"))
        assertEquals("2001:db8::1", LogGrouping.baseDomainOrIp("2001:db8::1", "1.1.1.1"))
        assertEquals("9.9.9.9", LogGrouping.baseDomainOrIp(null, "9.9.9.9"))
        assertEquals("9.9.9.9", LogGrouping.baseDomainOrIp("  ", "9.9.9.9"))
    }

    @Test
    fun noneKeepsEveryConnection() {
        val rows = LogGrouping.group(listOf(log("a.com"), log("a.com")), LogGroupingMode.NONE)
        assertEquals(2, rows.size)
        assertEquals("a.com:443 (TCP)", rows[0].displayTarget)
    }

    @Test
    fun exactMergesOnlyIdenticalRequests() {
        val rows = LogGrouping.group(
            listOf(log("A.com"), log("a.com"), log("a.com", port = 80), log("a.com", allowed = false)),
            LogGroupingMode.EXACT
        )
        assertEquals(listOf(2, 1, 1), rows.map { it.count })
        assertEquals(3, rows.map { it.key }.distinct().size)
    }

    @Test
    fun flexibleMergesSubdomainsAndSummarises() {
        val rows = LogGrouping.group(
            listOf(log("a.example.com"), log("b.example.com"), log("cdn.other.org"), log("api.solo.net")),
            LogGroupingMode.FLEXIBLE
        )
        assertEquals(3, rows.size)
        val merged = rows.first { it.groupedBaseDomain == "example.com" }
        assertEquals(2, merged.count)
        assertEquals("example.com (2 כתובות שונות)", merged.displayTarget)
        assertEquals("solo.net · api.solo.net", rows.first { it.groupedBaseDomain == "solo.net" }.displayTarget)
    }

    @Test
    fun flexibleDoesNotOfferBaseDomainForRawIps() {
        val row = LogGrouping.group(listOf(log(null, ip = "5.6.7.8")), LogGroupingMode.FLEXIBLE).single()
        assertNull(row.groupedBaseDomain)
        assertEquals("5.6.7.8:443 (TCP)", row.displayTarget)
    }

    @Test
    fun appsAreNeverMixed() {
        val rows = LogGrouping.group(listOf(log("a.com", pkg = "p1"), log("a.com", pkg = "p2")), LogGroupingMode.FLEXIBLE)
        assertEquals(2, rows.size)
    }
}
