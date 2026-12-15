package com.example.vpn

import com.example.vpn.ByteOps.readU16
import java.net.InetAddress

/** Minimal DNS wire-format reading plus REFUSED/NXDOMAIN reply building. */
internal object DnsWire {

    fun buildDnsRefusedPayload(query: ByteArray, offset: Int, length: Int, rcode: Int = 5): ByteArray? {
        if (length < 12) return null
        val qdCount = readU16(query, offset + 4)
        if (qdCount <= 0) return null

        // Walk question section to preserve exact query name + type + class
        var pos = offset + 12
        val end = offset + length
        for (i in 0 until qdCount) {
            pos = skipDnsName(query, pos, end) ?: return null
            if (pos + 4 > end) return null
            pos += 4
        }
        val responseLen = pos - offset
        val out = ByteArray(responseLen)
        System.arraycopy(query, offset, out, 0, responseLen)

        // Set QR=1, keep RD bit, set RA=1, RCODE=rcode (5=REFUSED, 3=NXDOMAIN)
        val flags0 = out[2].toInt() and 0xFF
        out[2] = (flags0 or 0x80).toByte()
        out[3] = (0x80 or (rcode and 0x0F)).toByte()
        // ANCOUNT = 0, NSCOUNT = 0, ARCOUNT = 0
        out[6] = 0; out[7] = 0
        out[8] = 0; out[9] = 0
        out[10] = 0; out[11] = 0
        return out
    }

    fun extractDnsQueryDomain(data: ByteArray, offset: Int, length: Int): String? {
        if (length < 13) return null
        val qr = (data[offset + 2].toInt() ushr 7) and 1
        if (qr != 0) return null
        val qdCount = readU16(data, offset + 4)
        if (qdCount < 1) return null
        return readDnsName(data, offset, offset + length, offset + 12)?.first
    }

    fun extractDnsResponseMappings(data: ByteArray, offset: Int, length: Int): List<Pair<String, String>> {
        if (length < 12) return emptyList()
        val qr = (data[offset + 2].toInt() ushr 7) and 1
        if (qr != 1) return emptyList()
        val qdCount = readU16(data, offset + 4)
        val anCount = readU16(data, offset + 6)
        if (anCount <= 0) return emptyList()

        val end = offset + length
        var pos = offset + 12
        var questionDomain: String? = null

        for (i in 0 until qdCount) {
            val parsed = readDnsName(data, offset, end, pos) ?: return emptyList()
            if (i == 0) questionDomain = parsed.first
            pos = parsed.second + 4
            if (pos > end) return emptyList()
        }

        val results = ArrayList<Pair<String, String>>(anCount)
        val primaryHost = questionDomain?.lowercase()

        for (i in 0 until anCount) {
            val nameResult = readDnsName(data, offset, end, pos) ?: break
            val rrDomain = primaryHost ?: nameResult.first.lowercase()
            pos = nameResult.second
            if (pos + 10 > end) break
            val type = readU16(data, pos)
            val rdLength = readU16(data, pos + 8)
            pos += 10
            if (pos + rdLength > end) break

            when (type) {
                1 -> if (rdLength == 4) { // A record
                    val ip = InetAddress.getByAddress(data.copyOfRange(pos, pos + 4)).hostAddress
                    if (ip != null) results.add(ip to rrDomain)
                }
                28 -> if (rdLength == 16) { // AAAA record
                    val ip = InetAddress.getByAddress(data.copyOfRange(pos, pos + 16)).hostAddress
                    if (ip != null) results.add(ip to rrDomain)
                }
            }
            pos += rdLength
        }
        return results
    }

    private fun readDnsName(packet: ByteArray, msgStart: Int, msgEnd: Int, startPos: Int): Pair<String, Int>? {
        val sb = StringBuilder(64)
        var pos = startPos
        var endPos = -1
        var jumps = 0

        while (pos < msgEnd && jumps < 16) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) {
                if (endPos == -1) endPos = pos + 1
                return sb.toString() to endPos
            }
            if ((len and 0xC0) == 0xC0) {
                if (pos + 1 >= msgEnd) return null
                val ptr = ((len and 0x3F) shl 8) or (packet[pos + 1].toInt() and 0xFF)
                if (endPos == -1) endPos = pos + 2
                pos = msgStart + ptr
                jumps++
            } else {
                pos++
                if (pos + len > msgEnd) return null
                if (sb.isNotEmpty()) sb.append('.')
                for (i in 0 until len) {
                    sb.append(packet[pos + i].toInt().toChar())
                }
                pos += len
            }
        }
        return null
    }

    private fun skipDnsName(packet: ByteArray, startPos: Int, msgEnd: Int): Int? {
        var pos = startPos
        while (pos < msgEnd) {
            val len = packet[pos].toInt() and 0xFF
            if (len == 0) return pos + 1
            if ((len and 0xC0) == 0xC0) {
                return if (pos + 2 <= msgEnd) pos + 2 else null
            }
            pos += 1 + len
        }
        return null
    }
}
