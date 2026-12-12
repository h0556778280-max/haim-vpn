package com.example.vpn

import com.example.data.model.FilterProvider
import com.example.data.preferences.FirewallSettings

/** What the active probes need from the network. Implemented over real sockets; faked in tests. */
internal interface ProbeTransport {
    /** Contacts the NetFree endpoint. Null when it cannot be reached. */
    fun netFreeEndpoint(probeUrl: String): NetFreeReply?

    /**
     * Lowercased subject and issuer names of every certificate the HTTPS host presented (the whole chain, so an
     * intercepting filter is recognised even when only its intermediate carries its name), or null.
     */
    fun tlsChain(host: String, port: Int): String?

    /** First bytes (lowercased) of the plain-HTTP front page of [host], or null. */
    fun portalPage(host: String): String?
}

/** [issuer] holds the lowercased certificate chain names (see [ProbeTransport.tlsChain]). */
internal data class NetFreeReply(val host: String, val issuer: String, val body: String?)

/**
 * Result of one detection round. [conclusive] is false when no probe could even reach the network: the round
 * says nothing about the provider and must neither confirm nor overturn an earlier result.
 */
internal data class ProbeOutcome(val provider: FilterProvider, val summary: String, val conclusive: Boolean)

/**
 * Decides which filtering provider a network uses.
 * Ordered cheapest-first; anything not positively recognised is a standard network (never assumed filtered).
 */
internal object ProviderProbe {

    fun keywords(csv: String): List<String> =
        csv.split(',', ';').map { it.trim().lowercase() }.filter { it.isNotEmpty() }

    /** Well-known HTTPS hosts whose certificate chain reveals TLS interception. Two answers are enough. */
    private val TLS_HOSTS = listOf("www.google.com", "www.cloudflare.com", "www.microsoft.com")
    private const val TLS_ANSWERS_NEEDED = 2

    fun detect(
        searchDomains: String?,
        settings: FirewallSettings,
        transport: ProbeTransport
    ): ProbeOutcome {
        val keywords = keywords(settings.etrogKeywords)

        // 1. Passive: DNS search domain of the network.
        val domainHint = searchDomains?.lowercase().orEmpty()
        if (keywords.any { domainHint.contains(it) }) {
            return ProbeOutcome(FilterProvider.ETROG, "זוהה לפי סיומת DNS ($domainHint)", true)
        }
        if (domainHint.contains("netfree")) {
            return ProbeOutcome(FilterProvider.NETFREE, "זוהה לפי סיומת DNS ($domainHint)", true)
        }

        var reached = false

        // 2. NetFree endpoint.
        transport.netFreeEndpoint(settings.netfreeProbeUrl)?.let { reply ->
            reached = true
            if (reply.issuer.contains("netfree", ignoreCase = true)) {
                return ProbeOutcome(FilterProvider.NETFREE, "זוהה שרת ותעודת נטפרי (${reply.host})", true)
            }
            if (reply.body.orEmpty().contains("netfree", ignoreCase = true)) {
                return ProbeOutcome(FilterProvider.NETFREE, "זוהה חיבור נטפרי פעיל (${reply.host})", true)
            }
        }

        // 3. TLS interception: certificate chains of several well-known HTTPS hosts (a filter may exempt one).
        var answers = 0
        for (host in TLS_HOSTS) {
            val chain = transport.tlsChain(host, 443)?.lowercase() ?: continue
            reached = true
            if (chain.contains("netfree")) {
                return ProbeOutcome(FilterProvider.NETFREE, "זוהתה תעודת SSL של נטפרי ($host)", true)
            }
            if (keywords.any { chain.contains(it) }) {
                return ProbeOutcome(FilterProvider.ETROG, "זוהתה תעודת SSL של אתרוג/רימון ($host)", true)
            }
            if (++answers >= TLS_ANSWERS_NEEDED) break
        }

        // 4. Etrog / Rimon portal page.
        val portalHost = settings.etrogProbeHost.trim()
        if (portalHost.isNotEmpty()) {
            transport.portalPage(portalHost)?.let { page ->
                reached = true
                val words = keywords + listOf("etrog", "rimon", "אתרוג", "רימון")
                if (words.any { page.contains(it) }) {
                    return ProbeOutcome(FilterProvider.ETROG, "זוהה פורטל אתרוג/רימון ($portalHost)", true)
                }
            }
        }

        return if (reached) {
            ProbeOutcome(FilterProvider.STANDARD, "רשת רגילה (לא זוהה סינון נטפרי או אתרוג)", true)
        } else {
            ProbeOutcome(FilterProvider.UNKNOWN, "לא ניתן לבדוק כרגע (אין תקשורת לבדיקה), מנסה שוב", false)
        }
    }
}
