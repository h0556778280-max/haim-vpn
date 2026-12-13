package com.example.settings.ipc

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ChangeBatcherTest {
    @Test fun keepsEveryDistinctNotificationOfABurst() {
        val b = ChangeBatcher<String>()
        b.add("signatures"); b.add("status"); b.add("status")
        val batch = b.drain()
        assertEquals(setOf("signatures", "status"), batch.items)
        assertFalse(batch.refreshAll)
    }

    @Test fun nullMeansRefreshEverything() {
        val b = ChangeBatcher<String>()
        b.add(null)
        assertTrue(b.drain().refreshAll)
    }

    @Test fun drainStartsAFreshBatch() {
        val b = ChangeBatcher<String>()
        b.add("a"); b.add(null)
        b.drain()
        val next = b.drain()
        assertTrue(next.items.isEmpty())
        assertFalse(next.refreshAll)
    }
}
