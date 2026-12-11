package com.example.vpn

/** Helpers for deciding whether the first client bytes of a flow are enough to read a TLS SNI / HTTP Host. */
internal object PayloadSniffer {
    /** Inspection stops after this many bytes; beyond it the flow is treated as uninspectable. */
    const val MAX_INSPECT_BYTES = 8192

    /**
     * True when [bytes] look like the beginning of a TLS ClientHello or an HTTP request whose headers are not
     * complete yet, i.e. waiting for more client data may still reveal the host.
     */
    fun isIncompleteTlsOrHttpHeader(bytes: ByteArray): Boolean {
        if (bytes.size >= MAX_INSPECT_BYTES) return false
        // Fragmented TLS ClientHello (e.g. post-quantum ClientHello larger than one segment)
        if (bytes.size >= 6 &&
            (bytes[0].toInt() and 0xFF) == 0x16 &&
            (bytes[1].toInt() and 0xFF) == 0x03 &&
            (bytes[5].toInt() and 0xFF) == 0x01
        ) {
            val recordLen = ((bytes[3].toInt() and 0xFF) shl 8) or (bytes[4].toInt() and 0xFF)
            return bytes.size < 5 + recordLen
        }
        // Fragmented HTTP request headers
        if (bytes.size < 2048) {
            val head = String(bytes, 0, minOf(bytes.size, 8), Charsets.US_ASCII)
            val isRequest = head.startsWith("GET ") || head.startsWith("POST ") ||
                head.startsWith("HEAD ") || head.startsWith("PUT ") ||
                head.startsWith("CONNECT ") || head.startsWith("OPTIONS ")
            if (isRequest) {
                val text = String(bytes, Charsets.US_ASCII)
                return !text.contains("\r\n\r\n") && !text.contains("\n\n")
            }
        }
        return false
    }
}
