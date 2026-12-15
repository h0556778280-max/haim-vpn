package com.example.vpn

import org.junit.Assert.assertEquals
import org.junit.Test

class StartKindTest {

    @Test
    fun `a null intent is a recovery start (sticky restart after process death)`() {
        assertEquals(StartKind.RECOVER, classifyStart(action = null, hasIntent = false, explicitExtra = false))
    }

    @Test
    fun `the system always-on start carries no extras of ours`() {
        assertEquals(StartKind.SYSTEM, classifyStart("android.net.VpnService", hasIntent = true, explicitExtra = false))
        assertEquals(StartKind.SYSTEM, classifyStart(null, hasIntent = true, explicitExtra = false))
    }

    @Test
    fun `our own button is an explicit start`() {
        assertEquals(StartKind.EXPLICIT, classifyStart(FirewallVpnService.ACTION_START, hasIntent = true, explicitExtra = true))
    }

    @Test
    fun `revive alarm and stop are recognised`() {
        assertEquals(StartKind.RECOVER, classifyStart(FirewallVpnService.ACTION_REVIVE, hasIntent = true, explicitExtra = false))
        assertEquals(StartKind.STOP, classifyStart(FirewallVpnService.ACTION_STOP, hasIntent = true, explicitExtra = false))
    }

    @Test
    fun `stop wins even without an intent flag`() {
        assertEquals(StartKind.STOP, classifyStart(FirewallVpnService.ACTION_STOP, hasIntent = false, explicitExtra = true))
    }
}
