package com.example.vpn

import com.example.data.model.FilterProvider
import org.junit.Assert.*
import org.junit.Test

class ProviderTrackerTest {
    private fun out(p: FilterProvider, conclusive: Boolean = true) = ProbeOutcome(p, "s", conclusive)
    private val netfree = out(FilterProvider.NETFREE)
    private val clean = out(FilterProvider.STANDARD)
    private val none = out(FilterProvider.UNKNOWN, conclusive = false)

    @Test fun positiveResultIsAdoptedImmediately() {
        assertEquals(FilterProvider.NETFREE, ProviderTracker().apply(FilterProvider.UNKNOWN, netfree).provider)
    }

    @Test fun inconclusiveRoundKeepsAFilteredResult() {
        assertEquals(FilterProvider.NETFREE, ProviderTracker().apply(FilterProvider.NETFREE, none).provider)
    }

    @Test fun inconclusiveRoundOnUnknownStaysUnknownNotStandard() {
        assertEquals(FilterProvider.UNKNOWN, ProviderTracker().apply(FilterProvider.UNKNOWN, none).provider)
    }

    @Test fun inconclusiveRoundKeepsStandard() {
        assertEquals(FilterProvider.STANDARD, ProviderTracker().apply(FilterProvider.STANDARD, none).provider)
    }

    @Test fun filteredNetworkNeedsTwoCleanRoundsToBeDowngraded() {
        val t = ProviderTracker()
        assertEquals(FilterProvider.NETFREE, t.apply(FilterProvider.NETFREE, clean).provider)
        assertTrue(t.pendingDowngrade)
        assertEquals(FilterProvider.STANDARD, t.apply(FilterProvider.NETFREE, clean).provider)
        assertFalse(t.pendingDowngrade)
    }

    @Test fun positiveRoundBetweenCleanRoundsResetsTheStreak() {
        val t = ProviderTracker()
        t.apply(FilterProvider.NETFREE, clean)
        t.apply(FilterProvider.NETFREE, netfree)
        assertFalse(t.pendingDowngrade)
        assertEquals(FilterProvider.NETFREE, t.apply(FilterProvider.NETFREE, clean).provider)
    }

    @Test fun standardNetworkIsNeverHeldBack() {
        assertEquals(FilterProvider.STANDARD, ProviderTracker().apply(FilterProvider.UNKNOWN, clean).provider)
    }

    @Test fun retryBacksOffAndIsCapped() {
        val d = (0..8).map { ProbeSchedule.nextDelayMs(it, none, false) }
        assertEquals(3_000L, d.first())
        assertEquals(120_000L, d.last())
        assertEquals(d, d.sorted())
    }

    @Test fun conclusiveRoundsVerifyLaterOrConfirmSoon() {
        assertEquals(ProbeSchedule.VERIFY_MS, ProbeSchedule.nextDelayMs(0, netfree, false))
        assertEquals(ProbeSchedule.CONFIRM_MS, ProbeSchedule.nextDelayMs(0, clean, true))
    }
}
