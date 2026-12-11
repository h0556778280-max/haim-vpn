package com.example.vpn

import com.example.data.model.FilterProvider
import com.example.data.preferences.FirewallSettings

/** What the active probes need from the network. Implemented over real sockets; faked in tests. */
internal interface ProbeTransport {
    /** Contacts the NetFree endpoint. Null when it cannot be reached. */
    fun netFreeEndpoint(probeUrl: String): NetFreeReply?

    /** Issuer DN of the certificate presented by an HTTPS host, or null. */
    fun tlsIssuer(host: String, port: Int): String?

    /** First bytes (lowercased) of the plain-HTTP front page of [host], or null. */
    fun portalPage(host: String): String?
}

internal data class NetFreeReply(val host: String, val issuer: String, val body: String?)

/**
 * Decides which filtering provider a network uses.
 * Ordered cheapest-first; anything not positively recognised is a standard network (never assumed filtered).
 */
internal object ProviderProbe {

    fun keywords(csv: String): List<String> =
        csv.split(',', ';').map { it.trim().lowercase() }.filter { it.isNotEmpty() }

    fun detect(
        searchDomains: String?,
        settings: FirewallSettings,
        transport: ProbeTransport
    ): Pair<FilterProvider, String> {
        val keywords = keywords(settings.etrogKeywords)

        // 1. Passive: DNS search domain of the network.
        val domainHint = searchDomains?.lowercase().orEmpty()
        if (keywords.any { domainHint.contains(it) }) {
            return FilterProvider.ETROG to "זוהה לפי סיומת DNS ($domainHint)"
        }
        if (domainHint.contains("netfree")) {
            return FilterProvider.NETFREE to "זוהה לפי סיומת DNS ($domainHint)"
        }

        // 2. NetFree endpoint.
        transport.netFreeEndpoint(settings.netfreeProbeUrl)?.let { reply ->
            if (reply.issuer.lowercase().contains("netfree")) {
                return FilterProvider.NETFREE to "זוהה שרת ותעודת נטפרי (${reply.host})"
            }
            val body = reply.body.orEmpty()
            if (body.contains("netfree", ignoreCase = true)) {
                return FilterProvider.NETFREE to "זוהה חיבור נטפרי פעיל (${reply.host})"
            }
        }

        // 3. TLS interception: issuer of a well-known HTTPS host.
        transport.tlsIssuer("www.google.com", 443)?.lowercase()?.let { issuer ->
            if (issuer.contains("netfree")) return FilterProvider.NETFREE to "זוהתה תעודת SSL של נטפרי"
            if (keywords.any { issuer.contains(it) }) {
                return FilterProvider.ETROG to "זוהתה תעודת SSL של אתרוג/רימון"
            }
        }

        // 4. Etrog / Rimon portal page.
        val portalHost = settings.etrogProbeHost.trim()
        if (portalHost.isNotEmpty()) {
            val page = transport.portalPage(portalHost)
            val words = keywords + listOf("etrog", "rimon", "אתרוג", "רימון")
            if (page != null && words.any { page.contains(it) }) {
                return FilterProvider.ETROG to "זוהה פורטל אתרוג/רימון ($portalHost)"
            }
        }

        return FilterProvider.STANDARD to "רשת רגילה (לא זוהה סינון נטפרי או אתרוג)"
    }
}
