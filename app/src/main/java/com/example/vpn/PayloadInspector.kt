package com.example.vpn

import com.example.vpn.ByteOps.readU16

/** Extracts the destination host from the first bytes of a TLS ClientHello or an HTTP request. */
internal object PayloadInspector {

    fun extractTlsSni(data: ByteArray, offset: Int, length: Int): String? {
        if (length < 43) return null
        // TLS Record: ContentType = 0x16 (Handshake), Version = 0x03 0x01..0x04
        if (data[offset].toInt() and 0xFF != 0x16) return null
        val handshakeStart = offset + 5
        if (handshakeStart + 4 > offset + length) return null
        // HandshakeType = 0x01 (ClientHello)
        if (data[handshakeStart].toInt() and 0xFF != 0x01) return null

        var pos = handshakeStart + 4 + 2 + 32 // header(4) + clientVersion(2) + random(32)
        val end = offset + length
        if (pos >= end) return null

        // Session ID
        val sessionIdLen = data[pos].toInt() and 0xFF
        pos += 1 + sessionIdLen
        if (pos + 2 > end) return null

        // Cipher suites
        val cipherSuitesLen = readU16(data, pos)
        pos += 2 + cipherSuitesLen
        if (pos + 1 > end) return null

        // Compression methods
        val compressionLen = data[pos].toInt() and 0xFF
        pos += 1 + compressionLen
        if (pos + 2 > end) return null

        // Extensions
        val extensionsLen = readU16(data, pos)
        pos += 2
        val extensionsEnd = minOf(end, pos + extensionsLen)

        while (pos + 4 <= extensionsEnd) {
            val extType = readU16(data, pos)
            val extLen = readU16(data, pos + 2)
            pos += 4
            if (pos + extLen > extensionsEnd) break
            if (extType == 0x0000 && extLen >= 5) {
                val listLen = readU16(data, pos)
                var sniPos = pos + 2
                val sniEnd = minOf(pos + extLen, sniPos + listLen)
                while (sniPos + 3 <= sniEnd) {
                    val nameType = data[sniPos].toInt() and 0xFF
                    val nameLen = readU16(data, sniPos + 1)
                    sniPos += 3
                    if (sniPos + nameLen > sniEnd) break
                    if (nameType == 0 && nameLen > 0) {
                        return String(data, sniPos, nameLen, Charsets.US_ASCII).lowercase()
                    }
                    sniPos += nameLen
                }
            }
            pos += extLen
        }
        return null
    }

    fun extractHttpHost(data: ByteArray, offset: Int, length: Int): String? {
        return extractHttpHostAndPath(data, offset, length)?.first
    }

    fun extractHttpHostAndPath(data: ByteArray, offset: Int, length: Int): Pair<String, String?>? {
        if (length < 16) return null
        val scanLen = minOf(length, 4096)
        val text = String(data, offset, scanLen, Charsets.US_ASCII)
        val firstLineEnd = text.indexOf('\n')
        if (firstLineEnd <= 0) return null
        val firstLine = text.substring(0, firstLineEnd).trim()
        if (!firstLine.contains("HTTP/")) return null

        val parts = firstLine.split(' ')
        var parsedPath: String? = null
        if (parts.size >= 2) {
            val target = parts[1].trim()
            parsedPath = if (target.startsWith("http://", ignoreCase = true) || target.startsWith("https://", ignoreCase = true)) {
                val schemeEnd = target.indexOf("://") + 3
                val slashIdx = target.indexOf('/', schemeEnd)
                if (slashIdx >= 0) target.substring(slashIdx) else "/"
            } else if (target.startsWith("/")) {
                target
            } else {
                null
            }
        }

        val lines = text.split('\n')
        for (i in 1 until lines.size) {
            val line = lines[i].trim()
            if (line.isEmpty()) break
            if (line.startsWith("Host:", ignoreCase = true)) {
                val value = line.substring(5).trim()
                val portIdx = value.indexOf(':')
                val host = (if (portIdx > 0) value.substring(0, portIdx) else value).lowercase()
                if (host.isNotEmpty()) {
                    return host to parsedPath
                }
            }
        }
        return null
    }
}
