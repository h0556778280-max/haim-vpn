package com.example

import com.example.data.model.FilterProvider
import com.example.data.model.NetworkTransport

/** Pure text helpers of the read-only network card and log list. */
object NetworkLabels {

    fun provider(name: String?): FilterProvider =
        runCatching { FilterProvider.valueOf(name.orEmpty()) }.getOrDefault(FilterProvider.UNKNOWN)

    fun transport(name: String?): NetworkTransport =
        runCatching { NetworkTransport.valueOf(name.orEmpty()) }.getOrDefault(NetworkTransport.UNKNOWN)

    fun providerLabel(p: FilterProvider): String = when (p) {
        FilterProvider.NETFREE -> "נטפרי"
        FilterProvider.ETROG -> "אתרוג"
        FilterProvider.STANDARD -> "רשת רגילה"
        FilterProvider.UNKNOWN -> "טרם זוהה"
    }

    fun transportLabel(t: NetworkTransport): String = when (t) {
        NetworkTransport.WIFI -> "Wi-Fi"
        NetworkTransport.CELLULAR -> "סלולר"
        NetworkTransport.ETHERNET -> "כבל רשת"
        NetworkTransport.UNKNOWN -> "ללא חיבור"
    }

    /** Domain when known, otherwise the address; always with the port. */
    fun logTarget(domain: String?, ip: String?, port: Int): String {
        val host = domain?.takeIf { it.isNotBlank() } ?: ip.orEmpty()
        return if (port > 0) "$host:$port" else host
    }
}
