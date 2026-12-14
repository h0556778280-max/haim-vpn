package com.example.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class LoadMeterTest {

    @Test
    fun `empty window reads zero`() {
        assertEquals(LoadMeter.Reading(0, 0), LoadMeter().roll())
    }

    @Test
    fun `load is busy share of the window and the window resets`() {
        val meter = LoadMeter()
        meter.addBusy(250); meter.addIdle(750)
        assertEquals(25, meter.roll().percent)
        meter.addBusy(500); meter.addIdle(500)
        assertEquals(50, meter.roll().percent)
    }

    @Test
    fun `peak tracks the highest recent window and forgets old ones`() {
        val meter = LoadMeter(historyWindows = 3)
        meter.addBusy(90); meter.addIdle(10)
        assertEquals(90, meter.roll().peakPercent)
        repeat(2) { meter.addBusy(10); meter.addIdle(90); assertEquals(90, meter.roll().peakPercent) }
        meter.addBusy(10); meter.addIdle(90)
        assertEquals(LoadMeter.Reading(10, 10), meter.roll())
    }

    @Test
    fun `negative durations are ignored`() {
        val meter = LoadMeter()
        meter.addBusy(-5); meter.addIdle(-5)
        assertEquals(0, meter.roll().percent)
    }
}
