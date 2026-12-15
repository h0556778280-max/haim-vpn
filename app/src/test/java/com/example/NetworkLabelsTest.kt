package com.example

import com.example.data.model.FilterProvider
import com.example.data.model.NetworkTransport
import org.junit.Assert.assertEquals
import org.junit.Test

class NetworkLabelsTest {
    @Test fun unknownNamesFallBackSafely() {
        assertEquals(FilterProvider.UNKNOWN, NetworkLabels.provider(null))
        assertEquals(FilterProvider.UNKNOWN, NetworkLabels.provider("garbage"))
        assertEquals(NetworkTransport.UNKNOWN, NetworkLabels.transport(""))
    }

    @Test fun knownNamesParse() {
        assertEquals(FilterProvider.NETFREE, NetworkLabels.provider("NETFREE"))
        assertEquals(NetworkTransport.WIFI, NetworkLabels.transport("WIFI"))
    }

    @Test fun everyProviderHasADistinctLabel() {
        val labels = FilterProvider.entries.map { NetworkLabels.providerLabel(it) }
        assertEquals(labels.size, labels.toSet().size)
        assertEquals("נטפרי", NetworkLabels.providerLabel(FilterProvider.NETFREE))
        assertEquals("אתרוג", NetworkLabels.providerLabel(FilterProvider.ETROG))
        assertEquals("רשת רגילה", NetworkLabels.providerLabel(FilterProvider.STANDARD))
    }

    @Test fun logTargetPrefersDomainAndAddsPort() {
        assertEquals("a.com:443", NetworkLabels.logTarget("a.com", "1.1.1.1", 443))
        assertEquals("1.1.1.1:80", NetworkLabels.logTarget(null, "1.1.1.1", 80))
        assertEquals("1.1.1.1", NetworkLabels.logTarget(" ", "1.1.1.1", 0))
    }

    @Test fun logFilterSplitsAllowedAndBlocked() {
        fun row(id: Long, ok: Boolean) = UiLogRow(id, 0, "a", "t", "TCP", ok, "")
        val rows = listOf(row(1, true), row(2, false))
        assertEquals(listOf(2L), LogFilter.BLOCKED.apply(rows).map { it.id })
        assertEquals(listOf(1L), LogFilter.ALLOWED.apply(rows).map { it.id })
        assertEquals(2, LogFilter.ALL.apply(rows).size)
    }
}
