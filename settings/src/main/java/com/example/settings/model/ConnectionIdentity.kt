package com.example.settings.model

import java.net.URLDecoder
import java.net.URLEncoder

/** A network connection the user can restrict traffic to: one Wi-Fi network (by name) or one SIM. */
data class KnownConnection(val key: String, val label: String, val transport: NetworkTransport)

/**
 * Stable identifiers of connections, and the plain-text encoding used to keep the lists in settings storage.
 * Pure (no Android), so it is unit tested.
 */
object ConnectionIdentity {
    private const val WIFI = "wifi:"
    private const val SIM = "sim:"
    const val ETHERNET = "ethernet"

    /** Wi-Fi networks are identified by their name; a blank / hidden name means "not readable". */
    fun wifiKey(ssid: String?): String? {
        val clean = ssid?.trim()?.removeSurrounding("\"")?.trim().orEmpty()
        if (clean.isEmpty() || clean == "<unknown ssid>" || clean == "0x") return null
        return WIFI + clean
    }

    fun simKey(subscriptionId: Int): String? = if (subscriptionId >= 0) "$SIM$subscriptionId" else null

    fun transportOf(key: String): NetworkTransport = when {
        key.startsWith(WIFI) -> NetworkTransport.WIFI
        key.startsWith(SIM) -> NetworkTransport.CELLULAR
        key == ETHERNET -> NetworkTransport.ETHERNET
        else -> NetworkTransport.UNKNOWN
    }

    /** Readable name for a stored key when no label is known. */
    fun fallbackLabel(key: String): String = when {
        key.startsWith(WIFI) -> "Wi-Fi: " + key.removePrefix(WIFI)
        key.startsWith(SIM) -> "SIM " + key.removePrefix(SIM)
        key == ETHERNET -> "חיבור קווי"
        else -> key
    }

    // ---- storage encoding: items separated by '\n', fields by '\t'; every text is URL-encoded ----------------

    private fun enc(s: String) = URLEncoder.encode(s, "UTF-8")
    private fun dec(s: String) = runCatching { URLDecoder.decode(s, "UTF-8") }.getOrDefault(s)

    fun encodeSet(keys: Set<String>): String = keys.sorted().joinToString("\n") { enc(it) }

    fun decodeSet(raw: String?): Set<String> =
        raw.orEmpty().split('\n').filter { it.isNotBlank() }.map(::dec).toCollection(LinkedHashSet())

    fun encodeAppMap(map: Map<String, Set<String>>): String =
        map.filterValues { it.isNotEmpty() }.entries.sortedBy { it.key }
            .joinToString("\n") { (pkg, keys) -> enc(pkg) + "\t" + keys.sorted().joinToString(",") { enc(it) } }

    fun decodeAppMap(raw: String?): Map<String, Set<String>> {
        val out = LinkedHashMap<String, Set<String>>()
        for (line in raw.orEmpty().split('\n')) {
            if (line.isBlank()) continue
            val parts = line.split('\t', limit = 2)
            if (parts.size != 2) continue
            val keys = parts[1].split(',').filter { it.isNotBlank() }.map(::dec).toCollection(LinkedHashSet())
            if (keys.isNotEmpty()) out[dec(parts[0])] = keys
        }
        return out
    }

    fun encodeKnown(list: List<KnownConnection>): String =
        list.joinToString("\n") { enc(it.key) + "\t" + enc(it.label) + "\t" + it.transport.name }

    fun decodeKnown(raw: String?): List<KnownConnection> =
        raw.orEmpty().split('\n').mapNotNull { line ->
            val p = line.split('\t')
            if (p.size != 3 || p[0].isBlank()) return@mapNotNull null
            val t = runCatching { NetworkTransport.valueOf(p[2]) }.getOrDefault(NetworkTransport.UNKNOWN)
            KnownConnection(dec(p[0]), dec(p[1]), t)
        }
}
