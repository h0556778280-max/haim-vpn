package com.example.vpn

/**
 * Short-lived cache for connection-owner lookups (an IPC to the system per new flow).
 * Keyed by the full 5-tuple; failures (negative uids) are never cached. Single-threaded use (selector thread).
 */
internal class UidCache(
    private val ttlMs: Long = 10_000L,
    private val maxEntries: Int = 256,
    private val clock: () -> Long
) {
    private class Entry(val uid: Int, val atMs: Long)

    private val map = HashMap<SessionKey, Entry>()

    fun getOrResolve(key: SessionKey, resolver: () -> Int): Int {
        val now = clock()
        map[key]?.let { if (now - it.atMs < ttlMs) return it.uid }
        val uid = resolver()
        if (uid >= 0) {
            if (map.size >= maxEntries) {
                map.entries.removeAll { now - it.value.atMs >= ttlMs }
                if (map.size >= maxEntries) map.clear()
            }
            map[key] = Entry(uid, now)
        }
        return uid
    }

    /** Cached owner of [key] if still fresh, without resolving. */
    fun peek(key: SessionKey): Int? {
        val e = map[key] ?: return null
        return if (clock() - e.atMs < ttlMs) e.uid else null
    }

    /** Stores an owner resolved elsewhere (a worker thread); even a failed (negative) result, so the replay does not resolve again. */
    fun put(key: SessionKey, uid: Int) {
        if (map.size >= maxEntries) {
            val now = clock()
            map.entries.removeAll { now - it.value.atMs >= ttlMs }
            if (map.size >= maxEntries) map.clear()
        }
        map[key] = Entry(uid, clock())
    }

    val size: Int get() = map.size
}
