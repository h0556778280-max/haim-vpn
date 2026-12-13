package com.example.settings.ui.screens

import com.example.settings.model.ConnectionLogEntity
import com.example.settings.model.FilterProvider
import com.example.settings.model.NetworkTransport
import org.junit.Assert.assertEquals
import org.junit.Test

class LogAppFilterTest {
    private fun log(id: Long, pkg: String, label: String) = ConnectionLogEntity(
        id = id, uid = 1, packageName = pkg, appLabel = label, destinationIp = "1.1.1.1",
        destinationPort = 443, protocol = "TCP", domain = null, allowed = true, reason = "",
        transport = NetworkTransport.entries.first(), provider = FilterProvider.entries.first()
    )

    private val logs = listOf(
        log(1, "a.app", "Alpha"), log(2, "b.app", "Beta"), log(3, "b.app", "Beta"), log(4, "c.app", "")
    )

    @Test fun nullKeepsEverything() = assertEquals(listOf(1L, 2L, 3L, 4L), logs.forApp(null).map { it.id })

    @Test fun filtersToOneApp() = assertEquals(listOf(2L, 3L), logs.forApp("b.app").map { it.id })

    @Test fun appsAreOrderedByFrequencyThenName() =
        assertEquals(listOf("b.app", "a.app", "c.app"), logs.distinctApps().map { it.packageName })

    @Test fun blankLabelFallsBackToPackage() =
        assertEquals("c.app", logs.distinctApps().last().label)
}
