package com.example.vpn

import com.example.domain.RuleEvaluator

/**
 * Pure content-stage inspection of the first client bytes of a TCP flow: which host (TLS SNI / HTTP Host) and
 * HTTP path they reveal, and whether more bytes are needed before a decision can be made.
 */
internal object FlowSniffer {

    class Result(
        val host: String?,
        val path: String?,
        val isTls: Boolean,
        val needMoreBytes: Boolean
    )

    /** Port 443 is read as TLS, port 80 as HTTP, any other port tries TLS first and then HTTP. */
    fun inspect(dstPort: Int, bytes: ByteArray): Result {
        var host: String? = null
        var path: String? = null
        var tls = false
        when (dstPort) {
            443 -> {
                host = PacketParser.extractTlsSni(bytes, 0, bytes.size)
                tls = host != null
            }
            80 -> {
                val hp = PacketParser.extractHttpHostAndPath(bytes, 0, bytes.size)
                host = hp?.first
                path = hp?.second
            }
            else -> {
                val sni = PacketParser.extractTlsSni(bytes, 0, bytes.size)
                if (sni != null) {
                    host = sni
                    tls = true
                } else {
                    val hp = PacketParser.extractHttpHostAndPath(bytes, 0, bytes.size)
                    host = hp?.first
                    path = hp?.second
                }
            }
        }
        val needMore = host == null && PayloadSniffer.isIncompleteTlsOrHttpHeader(bytes)
        return Result(host, path, tls, needMore)
    }

    /** Text shown in the log for a flow: `host` or `host/normalized/path` when an HTTP path is known. */
    fun logTarget(domain: String?, path: String?): String? =
        if (path != null && domain != null) "$domain${RuleEvaluator.normalizeRequestPath(path)}" else domain
}
