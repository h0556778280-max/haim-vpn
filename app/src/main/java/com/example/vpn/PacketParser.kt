package com.example.vpn

import java.net.InetAddress
import java.nio.ByteBuffer

/**
 * High-speed IPv4 / IPv6 / TCP / UDP / DNS / TLS SNI / HTTP Host parser and builder.
 * Operates directly on ByteArray/ByteBuffer slices to minimize heap allocations.
 */
object PacketParser {

    const val PROTO_ICMP = 1
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    const val PROTO_ICMPV6 = 58

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    data class ParsedPacket(
        val ipVersion: Int,
        val protocol: Int,
        val srcIp: ByteArray,
        val dstIp: ByteArray,
        val srcPort: Int,
        val dstPort: Int,
        val tcpSeq: Long,
        val tcpAck: Long,
        val tcpFlags: Int,
        val tcpWindow: Int,
        val payloadOffset: Int,
        val payloadLength: Int
    ) {
        val srcAddress: InetAddress get() = InetAddress.getByAddress(srcIp)
        val dstAddress: InetAddress get() = InetAddress.getByAddress(dstIp)
    }

    fun parse(data: ByteArray, length: Int): ParsedPacket? {
        if (length < 20) return null
        val version = (data[0].toInt() ushr 4) and 0x0F
        return when (version) {
            4 -> parseIpv4(data, length)
            6 -> parseIpv6(data, length)
            else -> null
        }
    }

    private fun parseIpv4(data: ByteArray, length: Int): ParsedPacket? {
        val ihl = (data[0].toInt() and 0x0F) * 4
        if (ihl < 20 || length < ihl) return null
        val totalLen = ((data[2].toInt() and 0xFF) shl 8) or (data[3].toInt() and 0xFF)
        val effectiveLen = minOf(length, totalLen)
        if (effectiveLen < ihl) return null

        // Drop IPv4 fragments: non-first fragments carry no transport header (ports would be garbage),
        // and the first fragment is incomplete. Our own packets set DF, so legitimate traffic is unaffected.
        val fragmentBits = ((data[6].toInt() and 0x3F) shl 8) or (data[7].toInt() and 0xFF)
        if (fragmentBits != 0) return null

        val protocol = data[9].toInt() and 0xFF
        val srcIp = data.copyOfRange(12, 16)
        val dstIp = data.copyOfRange(16, 20)

        return parseTransport(
            ipVersion = 4,
            protocol = protocol,
            srcIp = srcIp,
            dstIp = dstIp,
            data = data,
            transportOffset = ihl,
            packetLength = effectiveLen
        )
    }

    private fun parseIpv6(data: ByteArray, length: Int): ParsedPacket? {
        if (length < 40) return null
        val payloadLen = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        val effectiveLen = minOf(length, 40 + payloadLen)
        val nextHeader = data[6].toInt() and 0xFF
        val srcIp = data.copyOfRange(8, 24)
        val dstIp = data.copyOfRange(24, 40)

        return parseTransport(
            ipVersion = 6,
            protocol = nextHeader,
            srcIp = srcIp,
            dstIp = dstIp,
            data = data,
            transportOffset = 40,
            packetLength = effectiveLen
        )
    }

    private fun parseTransport(
        ipVersion: Int,
        protocol: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        data: ByteArray,
        transportOffset: Int,
        packetLength: Int
    ): ParsedPacket? {
        return when (protocol) {
            PROTO_TCP -> {
                if (packetLength < transportOffset + 20) return null
                val srcPort = readU16(data, transportOffset)
                val dstPort = readU16(data, transportOffset + 2)
                val seq = readU32(data, transportOffset + 4)
                val ack = readU32(data, transportOffset + 8)
                val dataOffset = ((data[transportOffset + 12].toInt() ushr 4) and 0x0F) * 4
                if (dataOffset < 20 || packetLength < transportOffset + dataOffset) return null
                val flags = data[transportOffset + 13].toInt() and 0x3F
                val window = readU16(data, transportOffset + 14)
                val payloadOffset = transportOffset + dataOffset
                val payloadLength = (packetLength - payloadOffset).coerceAtLeast(0)
                ParsedPacket(
                    ipVersion = ipVersion,
                    protocol = PROTO_TCP,
                    srcIp = srcIp,
                    dstIp = dstIp,
                    srcPort = srcPort,
                    dstPort = dstPort,
                    tcpSeq = seq,
                    tcpAck = ack,
                    tcpFlags = flags,
                    tcpWindow = window,
                    payloadOffset = payloadOffset,
                    payloadLength = payloadLength
                )
            }
            PROTO_UDP -> {
                if (packetLength < transportOffset + 8) return null
                val srcPort = readU16(data, transportOffset)
                val dstPort = readU16(data, transportOffset + 2)
                val udpLen = readU16(data, transportOffset + 4)
                val payloadOffset = transportOffset + 8
                val maxAvailable = (packetLength - payloadOffset).coerceAtLeast(0)
                val payloadLength = minOf(maxAvailable, (udpLen - 8).coerceAtLeast(0))
                ParsedPacket(
                    ipVersion = ipVersion,
                    protocol = PROTO_UDP,
                    srcIp = srcIp,
                    dstIp = dstIp,
                    srcPort = srcPort,
                    dstPort = dstPort,
                    tcpSeq = 0L,
                    tcpAck = 0L,
                    tcpFlags = 0,
                    tcpWindow = 0,
                    payloadOffset = payloadOffset,
                    payloadLength = payloadLength
                )
            }
            else -> null
        }
    }

    fun buildTcpPacket(
        ipVersion: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        seq: Long,
        ack: Long,
        flags: Int,
        window: Int = 65535,
        payload: ByteArray? = null,
        payloadOffset: Int = 0,
        payloadLength: Int = 0,
        mssOption: Int? = null
    ): ByteArray {
        val ipHeaderLen = if (ipVersion == 4) 20 else 40
        val tcpOptionsLen = if (mssOption != null && (flags and TCP_SYN) != 0) 4 else 0
        val tcpHeaderLen = 20 + tcpOptionsLen
        val totalLen = ipHeaderLen + tcpHeaderLen + payloadLength
        val out = ByteArray(totalLen)

        if (ipVersion == 4) {
            writeIpv4Header(out, totalLen, PROTO_TCP, srcIp, dstIp)
        } else {
            writeIpv6Header(out, tcpHeaderLen + payloadLength, PROTO_TCP, srcIp, dstIp)
        }

        val t = ipHeaderLen
        writeU16(out, t, srcPort)
        writeU16(out, t + 2, dstPort)
        writeU32(out, t + 4, seq)
        writeU32(out, t + 8, ack)
        out[t + 12] = ((tcpHeaderLen / 4) shl 4).toByte()
        out[t + 13] = (flags and 0x3F).toByte()
        writeU16(out, t + 14, window.coerceIn(0, 65535))
        // checksum at t+16 = 0
        // urgent pointer at t+18 = 0

        if (tcpOptionsLen == 4 && mssOption != null) {
            out[t + 20] = 0x02
            out[t + 21] = 0x04
            writeU16(out, t + 22, mssOption)
        }

        if (payload != null && payloadLength > 0) {
            System.arraycopy(payload, payloadOffset, out, t + tcpHeaderLen, payloadLength)
        }

        val tcpChecksum = computeTransportChecksum(
            ipVersion = ipVersion,
            protocol = PROTO_TCP,
            srcIp = srcIp,
            dstIp = dstIp,
            data = out,
            transportOffset = t,
            transportLength = tcpHeaderLen + payloadLength
        )
        writeU16(out, t + 16, tcpChecksum)
        return out
    }

    fun buildUdpPacket(
        ipVersion: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size
    ): ByteArray {
        val ipHeaderLen = if (ipVersion == 4) 20 else 40
        val udpLen = 8 + payloadLength
        val totalLen = ipHeaderLen + udpLen
        val out = ByteArray(totalLen)

        if (ipVersion == 4) {
            writeIpv4Header(out, totalLen, PROTO_UDP, srcIp, dstIp)
        } else {
            writeIpv6Header(out, udpLen, PROTO_UDP, srcIp, dstIp)
        }

        val u = ipHeaderLen
        writeU16(out, u, srcPort)
        writeU16(out, u + 2, dstPort)
        writeU16(out, u + 4, udpLen)
        if (payloadLength > 0) {
            System.arraycopy(payload, payloadOffset, out, u + 8, payloadLength)
        }

        val udpChecksum = computeTransportChecksum(
            ipVersion = ipVersion,
            protocol = PROTO_UDP,
            srcIp = srcIp,
            dstIp = dstIp,
            data = out,
            transportOffset = u,
            transportLength = udpLen
        )
        writeU16(out, u + 6, if (udpChecksum == 0 && ipVersion == 6) 0xFFFF else udpChecksum)
        return out
    }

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

    private fun writeIpv4Header(
        out: ByteArray,
        totalLen: Int,
        protocol: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        out[0] = 0x45
        out[1] = 0x00
        writeU16(out, 2, totalLen)
        writeU16(out, 4, 0)
        writeU16(out, 6, 0x4000) // Don't fragment
        out[8] = 64
        out[9] = protocol.toByte()
        out[10] = 0; out[11] = 0
        System.arraycopy(srcIp, 0, out, 12, 4)
        System.arraycopy(dstIp, 0, out, 16, 4)
        val csum = computeOnesComplementChecksum(out, 0, 20, initialSum = 0)
        writeU16(out, 10, csum)
    }

    private fun writeIpv6Header(
        out: ByteArray,
        payloadLen: Int,
        nextHeader: Int,
        srcIp: ByteArray,
        dstIp: ByteArray
    ) {
        out[0] = 0x60
        out[1] = 0x00
        out[2] = 0x00
        out[3] = 0x00
        writeU16(out, 4, payloadLen)
        out[6] = nextHeader.toByte()
        out[7] = 64
        System.arraycopy(srcIp, 0, out, 8, 16)
        System.arraycopy(dstIp, 0, out, 24, 16)
    }

    private fun computeTransportChecksum(
        ipVersion: Int,
        protocol: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        data: ByteArray,
        transportOffset: Int,
        transportLength: Int
    ): Int {
        var sum = 0
        if (ipVersion == 4) {
            for (i in 0 until 4 step 2) {
                sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
                sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
            }
            sum += protocol and 0xFF
            sum += transportLength and 0xFFFF
        } else {
            for (i in 0 until 16 step 2) {
                sum += ((srcIp[i].toInt() and 0xFF) shl 8) or (srcIp[i + 1].toInt() and 0xFF)
                sum += ((dstIp[i].toInt() and 0xFF) shl 8) or (dstIp[i + 1].toInt() and 0xFF)
            }
            sum += (transportLength ushr 16) and 0xFFFF
            sum += transportLength and 0xFFFF
            sum += protocol and 0xFF
        }
        return computeOnesComplementChecksum(data, transportOffset, transportLength, sum)
    }

    private fun computeOnesComplementChecksum(
        data: ByteArray,
        offset: Int,
        length: Int,
        initialSum: Int
    ): Int {
        var sum = initialSum
        var i = offset
        val end = offset + length
        while (i + 1 < end) {
            sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF)
            i += 2
        }
        if (i < end) {
            sum += (data[i].toInt() and 0xFF) shl 8
        }
        while ((sum ushr 16) != 0) {
            sum = (sum and 0xFFFF) + (sum ushr 16)
        }
        return sum.inv() and 0xFFFF
    }

    fun readU16(data: ByteArray, offset: Int): Int =
        ((data[offset].toInt() and 0xFF) shl 8) or (data[offset + 1].toInt() and 0xFF)

    fun readU32(data: ByteArray, offset: Int): Long =
        ((data[offset].toLong() and 0xFF) shl 24) or
            ((data[offset + 1].toLong() and 0xFF) shl 16) or
            ((data[offset + 2].toLong() and 0xFF) shl 8) or
            (data[offset + 3].toLong() and 0xFF)

    fun writeU16(data: ByteArray, offset: Int, value: Int) {
        data[offset] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 1] = (value and 0xFF).toByte()
    }

    fun writeU32(data: ByteArray, offset: Int, value: Long) {
        data[offset] = ((value ushr 24) and 0xFF).toByte()
        data[offset + 1] = ((value ushr 16) and 0xFF).toByte()
        data[offset + 2] = ((value ushr 8) and 0xFF).toByte()
        data[offset + 3] = (value and 0xFF).toByte()
    }

    fun copyFromBuffer(buffer: ByteBuffer): ByteArray {
        val len = buffer.remaining()
        val arr = ByteArray(len)
        buffer.get(arr)
        return arr
    }
}
