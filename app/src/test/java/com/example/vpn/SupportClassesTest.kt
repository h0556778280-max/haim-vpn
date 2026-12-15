package com.example.vpn

import com.example.data.model.LogGroupingMode
import com.example.data.model.NetworkContext
import com.example.data.preferences.FirewallSettings
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SupportClassesTest {

    // ---- ConnectionLogger ----------------------------------------------------------------

    private fun logger(
        settings: FirewallSettings,
        clock: () -> Long
    ) = ConnectionLogger(settings = { settings }, clock = clock)

    private fun ConnectionLogger.log(domain: String = "a.com", allowed: Boolean = true) =
        record(10, "pkg", "App", "1.2.3.4", 443, "TCP", domain, allowed, "r", NetworkContext())

    private fun ConnectionLogger.drain(): List<com.example.data.db.ConnectionLogEntity> {
        val out = ArrayList<com.example.data.db.ConnectionLogEntity>()
        runBlocking { flush { out.addAll(it) } }
        return out
    }

    @Test
    fun `logger drops duplicates inside the window and keeps them after it`() {
        var now = 1_000L
        val l = logger(FirewallSettings(loggingEnabled = true, logGroupingMode = LogGroupingMode.FLEXIBLE)) { now }
        l.log(); l.log()
        now += 4_000L
        l.log()
        now += 2_000L // 6s after the first accepted entry
        l.log()
        assertEquals(2, l.drain().size)
    }

    @Test
    fun `logger distinguishes verdict and domain`() {
        val l = logger(FirewallSettings(loggingEnabled = true, logGroupingMode = LogGroupingMode.FLEXIBLE)) { 1L }
        l.log("a.com", true); l.log("a.com", false); l.log("b.com", true)
        assertEquals(3, l.drain().size)
    }

    @Test
    fun `logger without grouping keeps every entry`() {
        val l = logger(FirewallSettings(loggingEnabled = true, logGroupingMode = LogGroupingMode.NONE)) { 1L }
        repeat(5) { l.log() }
        assertEquals(5, l.drain().size)
    }

    @Test
    fun `logger buffer is bounded and frees room after a flush`() {
        val l = ConnectionLogger(
            settings = { FirewallSettings(loggingEnabled = true, logGroupingMode = LogGroupingMode.NONE) },
            clock = { 1L },
            maxBuffered = 10
        )
        repeat(25) { l.log() }
        assertEquals(10, l.drain().size)
        repeat(3) { l.log() }
        assertEquals(3, l.drain().size)
    }

    @Test
    fun `logger records nothing when logging is disabled`() {
        val l = logger(FirewallSettings(loggingEnabled = false)) { 1L }
        l.log()
        assertFalse(l.hasPending())
    }

    @Test
    fun `logger flush respects batch size and total limit`() {
        val l = logger(FirewallSettings(loggingEnabled = true, logGroupingMode = LogGroupingMode.NONE)) { 1L }
        repeat(400) { l.log() }
        val batches = ArrayList<Int>()
        runBlocking { l.flush(maxEntries = 256, batchSize = 100) { batches.add(it.size) } }
        assertEquals(listOf(100, 100, 100), batches) // stops once the limit is reached
        assertTrue(l.hasPending())
        assertEquals(100, l.drain().size)
    }

    // ---- DnsCache -------------------------------------------------------------------------

    @Test
    fun `dns cache evicts least recently used entry`() {
        val c = DnsCache(maxEntries = 3)
        c["1.1.1.1"] = "a"; c["2.2.2.2"] = "b"; c["3.3.3.3"] = "c"
        assertEquals("a", c["1.1.1.1"]) // touch a -> b is now eldest
        c["4.4.4.4"] = "d"
        assertNull(c["2.2.2.2"])
        assertEquals("a", c["1.1.1.1"])
        assertEquals(3, c.size)
    }

    // ---- UidCache -------------------------------------------------------------------------

    private fun key(port: Int) = SessionKey(4, 6, byteArrayOf(10, 0, 0, 1), port, byteArrayOf(1, 1, 1, 1), 443)

    @Test
    fun `uid cache resolves once per ttl`() {
        var now = 0L
        val cache = UidCache(ttlMs = 1_000L, clock = { now })
        var calls = 0
        repeat(3) { cache.getOrResolve(key(1000)) { calls++; 10123 } }
        assertEquals(1, calls)
        now = 1_500L
        assertEquals(10123, cache.getOrResolve(key(1000)) { calls++; 10123 })
        assertEquals(2, calls)
    }

    @Test
    fun `uid cache never stores failures`() {
        val cache = UidCache(clock = { 0L })
        var calls = 0
        repeat(3) { assertEquals(-1, cache.getOrResolve(key(1)) { calls++; -1 }) }
        assertEquals(3, calls)
        assertEquals(0, cache.size)
    }

    @Test
    fun `uid cache stays bounded`() {
        val cache = UidCache(ttlMs = 10_000L, maxEntries = 4, clock = { 0L })
        for (p in 1..20) cache.getOrResolve(key(p)) { 1 }
        assertTrue(cache.size <= 4)
    }

    @Test
    fun `uid cache put makes a worker result visible and expires`() {
        var now = 0L
        val cache = UidCache(ttlMs = 1_000L, clock = { now })
        assertEquals(null, cache.peek(key(7)))
        cache.put(key(7), 10200)
        assertEquals(10200, cache.peek(key(7)))
        // The replay must not resolve again, even for a failed lookup.
        cache.put(key(8), -1)
        var calls = 0
        assertEquals(-1, cache.getOrResolve(key(8)) { calls++; 5 })
        assertEquals(0, calls)
        now = 2_000L
        assertEquals(null, cache.peek(key(7)))
    }
}
