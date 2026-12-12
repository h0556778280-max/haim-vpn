package com.example.settings.ui.screens

import com.example.settings.model.ConnectionLogEntity
import com.example.settings.model.FilterProvider
import com.example.settings.model.NetworkTransport
import com.example.settings.model.LogGroupingMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Test

class LogFilterTest {
    private fun log(id: Long, allowed: Boolean) = ConnectionLogEntity(
        id = id, uid = 1, packageName = "p", appLabel = "P", destinationIp = "1.1.1.1",
        destinationPort = 443, protocol = "TCP", domain = null, allowed = allowed, reason = "",
        transport = NetworkTransport.entries.first(), provider = FilterProvider.entries.first()
    )

    private val logs = listOf(log(1, true), log(2, false), log(3, true))

    @Test fun allKeepsEverything() = assertEquals(listOf(1L, 2L, 3L), LogFilter.ALL.apply(logs).map { it.id })
    @Test fun blockedKeepsOnlyBlocked() = assertEquals(listOf(2L), LogFilter.BLOCKED.apply(logs).map { it.id })
    @Test fun allowedKeepsOnlyAllowed() = assertEquals(listOf(1L, 3L), LogFilter.ALLOWED.apply(logs).map { it.id })

    @Test fun everyGroupingModeHasItsOwnDescription() {
        val texts = LogGroupingMode.entries.map { it.hebrewDescription() }
        assertEquals(texts.size, texts.toSet().size)
        assertNotEquals("", texts.first())
    }
}
