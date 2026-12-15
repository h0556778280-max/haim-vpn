package com.example.settings.ui.screens

import com.example.settings.model.InstalledAppInfo
import org.junit.Assert.assertEquals
import org.junit.Test

class AppPickerFilterTest {
    private val apps = listOf(
        InstalledAppInfo("com.waze", 1, "Waze", false),
        InstalledAppInfo("com.android.chrome", 2, "Chrome", true)
    )

    @Test fun blankQueryKeepsAll() = assertEquals(apps, apps.matching("  "))

    @Test fun matchesLabelIgnoringCase() =
        assertEquals(listOf(apps[0]), apps.matching("WAZE"))

    @Test fun matchesPackageName() =
        assertEquals(listOf(apps[1]), apps.matching("android.chrome"))

    @Test fun noMatchGivesEmpty() = assertEquals(emptyList<InstalledAppInfo>(), apps.matching("zzz"))
}
