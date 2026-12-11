package com.example.vpn

/** Bounded, thread-safe LRU map from resolved IP address text to the hostname that resolved to it. */
internal class DnsCache(private val maxEntries: Int = 2048) {
    private val map = object : LinkedHashMap<String, String>(512, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?): Boolean =
            size > maxEntries
    }

    operator fun get(ip: String): String? = synchronized(map) { map[ip] }

    operator fun set(ip: String, host: String) {
        synchronized(map) { map[ip] = host }
    }

    val size: Int get() = synchronized(map) { map.size }
}
