package com.example.vpn

import java.net.InetAddress
import java.nio.ByteBuffer

/**
 * IPv4/IPv6 + TCP/UDP header parser. Building, DNS and payload inspection live in
 * [PacketBuilder], [DnsWire] and [PayloadInspector]; the delegating functions below keep the old API.
 */
object PacketParser {

    const val PROTO_ICMP = 1
    const val PROTO_IGMP = 2
    const val PROTO_TCP = 6
    const val PROTO_UDP = 17
    const val PROTO_ICMPV6 = 58

    const val TCP_FIN = 0x01
    const val TCP_SYN = 0x02
    const val TCP_RST = 0x04
    const val TCP_PSH = 0x08
    const val TCP_ACK = 0x10

    internal const val ICMP_ECHO_HEADER_LEN = 8
    internal const val ICMP4_ECHO_REQUEST = 8
    internal const val ICMP4_ECHO_REPLY = 0
    internal const val ICMP6_ECHO_REQUEST = 128
    internal const val ICMP6_ECHO_REPLY = 129

    /** [ParsedPacket.windowScale] when the segment carried no window-scale option. */
    const val NO_WINDOW_SCALE = -1
    private const val MAX_WINDOW_SHIFT = 14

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
        val payloadLength: Int,
        /** Shift count from a SYN's window-scale option (RFC 7323), or [NO_WINDOW_SCALE]. */
        val windowScale: Int = NO_WINDOW_SCALE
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

    /**
     * IP protocol number of a packet the engine cannot relay (ESP, GRE, SCTP, ...), or -1 when the packet is
     * relayable, a protocol that is ignored on purpose (IGMP, other ICMP), a fragment, or malformed.
     * Android gives a VPN app no raw sockets, so these can only be reported, never forwarded.
     */
    fun unsupportedProtocol(data: ByteArray, length: Int): Int {
        if (length < 20) return -1
        val protocol = when ((data[0].toInt() ushr 4) and 0x0F) {
            4 -> if ((((data[6].toInt() and 0x3F) shl 8) or (data[7].toInt() and 0xFF)) != 0) -1 else data[9].toInt() and 0xFF
            6 -> ipv6FinalProtocol(data, length)
            else -> -1
        }
        return when (protocol) {
            -1, PROTO_TCP, PROTO_UDP, PROTO_ICMP, PROTO_ICMPV6, PROTO_IGMP -> -1
            else -> protocol
        }
    }

    private fun ipv6FinalProtocol(data: ByteArray, length: Int): Int {
        if (length < IPV6_HEADER_LEN) return -1
        var nextHeader = data[6].toInt() and 0xFF
        var offset = IPV6_HEADER_LEN
        var walked = 0
        while (nextHeader.isIpv6ExtensionHeader()) {
            if (++walked > MAX_IPV6_EXTENSION_HEADERS || offset + 8 > length) return -1
            if (nextHeader == IPV6_FRAGMENT) return -1
            val len = ipv6ExtensionLength(nextHeader, data, offset)
            nextHeader = data[offset].toInt() and 0xFF
            offset += len
        }
        return nextHeader
    }

    fun protocolName(protocol: Int): String = when (protocol) {
        2 -> "IGMP"
        41 -> "IPv6-in-IP"
        47 -> "GRE"
        50 -> "ESP"
        51 -> "AH"
        132 -> "SCTP"
        else -> "IP-$protocol"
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

    internal const val IPV6_HEADER_LEN = 40
    internal const val MAX_IPV6_EXTENSION_HEADERS = 8

    private fun parseIpv6(data: ByteArray, length: Int): ParsedPacket? {
        if (length < IPV6_HEADER_LEN) return null
        val payloadLen = ((data[4].toInt() and 0xFF) shl 8) or (data[5].toInt() and 0xFF)
        val effectiveLen = minOf(length, IPV6_HEADER_LEN + payloadLen)
        val srcIp = data.copyOfRange(8, 24)
        val dstIp = data.copyOfRange(24, 40)

        // Skip extension headers to reach the transport header.
        var nextHeader = data[6].toInt() and 0xFF
        var offset = IPV6_HEADER_LEN
        var skipped = 0
        while (nextHeader.isIpv6ExtensionHeader()) {
            if (++skipped > MAX_IPV6_EXTENSION_HEADERS || offset + 8 > effectiveLen) return null
            val headerLen = when (nextHeader) {
                IPV6_FRAGMENT -> {
                    // Only an "atomic" fragment (offset 0, no more fragments) is a whole packet; real
                    // fragments would need reassembly, which IPv6 senders rarely trigger on a phone.
                    val fragmentField = ByteOps.readU16(data, offset + 2)
                    if ((fragmentField and 0xFFF9) != 0) return null
                    8
                }
                else -> ipv6ExtensionLength(nextHeader, data, offset)
            }
            nextHeader = data[offset].toInt() and 0xFF
            offset += headerLen
        }
        if (offset > effectiveLen) return null

        return parseTransport(
            ipVersion = 6,
            protocol = nextHeader,
            srcIp = srcIp,
            dstIp = dstIp,
            data = data,
            transportOffset = offset,
            packetLength = effectiveLen
        )
    }

    internal const val IPV6_HOP_BY_HOP = 0
    internal const val IPV6_ROUTING = 43
    internal const val IPV6_FRAGMENT = 44
    internal const val IPV6_AUTH = 51
    internal const val IPV6_DEST_OPTIONS = 60

    /** Byte length of a non-fragment IPv6 extension header of [type] starting at [offset]. */
    internal fun ipv6ExtensionLength(type: Int, data: ByteArray, offset: Int): Int {
        val field = data[offset + 1].toInt() and 0xFF
        return if (type == IPV6_AUTH) (field + 2) * 4 else (field + 1) * 8
    }

    internal fun Int.isIpv6ExtensionHeader() =
        this == IPV6_HOP_BY_HOP || this == IPV6_ROUTING || this == IPV6_FRAGMENT ||
            this == IPV6_AUTH || this == IPV6_DEST_OPTIONS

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
                val srcPort = ByteOps.readU16(data, transportOffset)
                val dstPort = ByteOps.readU16(data, transportOffset + 2)
                val seq = ByteOps.readU32(data, transportOffset + 4)
                val ack = ByteOps.readU32(data, transportOffset + 8)
                val dataOffset = ((data[transportOffset + 12].toInt() ushr 4) and 0x0F) * 4
                if (dataOffset < 20 || packetLength < transportOffset + dataOffset) return null
                val flags = data[transportOffset + 13].toInt() and 0x3F
                val window = ByteOps.readU16(data, transportOffset + 14)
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
                    payloadLength = payloadLength,
                    windowScale = if ((flags and TCP_SYN) != 0) {
                        readWindowScale(data, transportOffset + 20, transportOffset + dataOffset)
                    } else {
                        NO_WINDOW_SCALE
                    }
                )
            }
            PROTO_UDP -> {
                if (packetLength < transportOffset + 8) return null
                val srcPort = ByteOps.readU16(data, transportOffset)
                val dstPort = ByteOps.readU16(data, transportOffset + 2)
                val udpLen = ByteOps.readU16(data, transportOffset + 4)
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
            PROTO_ICMP, PROTO_ICMPV6 -> {
                // Only echo requests (ping) are relayed; every other ICMP message is ignored.
                val expected = if (ipVersion == 4) PROTO_ICMP else PROTO_ICMPV6
                if (protocol != expected || packetLength < transportOffset + ICMP_ECHO_HEADER_LEN) return null
                val type = data[transportOffset].toInt() and 0xFF
                val code = data[transportOffset + 1].toInt() and 0xFF
                if (type != (if (ipVersion == 4) ICMP4_ECHO_REQUEST else ICMP6_ECHO_REQUEST) || code != 0) return null
                ParsedPacket(
                    ipVersion = ipVersion,
                    protocol = protocol,
                    srcIp = srcIp,
                    dstIp = dstIp,
                    srcPort = 0,
                    dstPort = 0,
                    tcpSeq = 0L,
                    tcpAck = 0L,
                    tcpFlags = 0,
                    tcpWindow = 0,
                    payloadOffset = transportOffset,
                    payloadLength = packetLength - transportOffset
                )
            }
            else -> null
        }
    }

    /** Walks the TCP options in [from, end) looking for kind 3 (window scale). Malformed options yield none. */
    internal fun readWindowScale(data: ByteArray, from: Int, end: Int): Int {
        var i = from
        while (i < end) {
            when (val kind = data[i].toInt() and 0xFF) {
                0 -> return NO_WINDOW_SCALE
                1 -> i += 1
                else -> {
                    if (i + 1 >= end) return NO_WINDOW_SCALE
                    val length = data[i + 1].toInt() and 0xFF
                    if (length < 2 || i + length > end) return NO_WINDOW_SCALE
                    if (kind == 3 && length == 3) {
                        return minOf(data[i + 2].toInt() and 0xFF, MAX_WINDOW_SHIFT)
                    }
                    i += length
                }
            }
        }
        return NO_WINDOW_SCALE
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
        mssOption: Int? = null,
        windowScaleOption: Int? = null
    ): ByteArray = PacketBuilder.buildTcpPacket(
        ipVersion, srcIp, dstIp, srcPort, dstPort, seq, ack, flags,
        window, payload, payloadOffset, payloadLength, mssOption, windowScaleOption
    )

    fun buildUdpPacket(
        ipVersion: Int,
        srcIp: ByteArray,
        dstIp: ByteArray,
        srcPort: Int,
        dstPort: Int,
        payload: ByteArray,
        payloadOffset: Int = 0,
        payloadLength: Int = payload.size
    ): ByteArray = PacketBuilder.buildUdpPacket(
        ipVersion, srcIp, dstIp, srcPort, dstPort, payload, payloadOffset, payloadLength
    )

    fun buildDnsRefusedPayload(query: ByteArray, offset: Int, length: Int, rcode: Int = 5): ByteArray? =
        DnsWire.buildDnsRefusedPayload(query, offset, length, rcode)

    fun extractDnsQueryDomain(data: ByteArray, offset: Int, length: Int): String? =
        DnsWire.extractDnsQueryDomain(data, offset, length)

    fun extractDnsResponseMappings(data: ByteArray, offset: Int, length: Int): List<Pair<String, String>> =
        DnsWire.extractDnsResponseMappings(data, offset, length)

    fun extractTlsSni(data: ByteArray, offset: Int, length: Int): String? =
        PayloadInspector.extractTlsSni(data, offset, length)

    fun extractHttpHost(data: ByteArray, offset: Int, length: Int): String? =
        PayloadInspector.extractHttpHostAndPath(data, offset, length)?.first

    fun extractHttpHostAndPath(data: ByteArray, offset: Int, length: Int): Pair<String, String?>? =
        PayloadInspector.extractHttpHostAndPath(data, offset, length)

    fun readU16(data: ByteArray, offset: Int): Int = ByteOps.readU16(data, offset)
    fun readU32(data: ByteArray, offset: Int): Long = ByteOps.readU32(data, offset)
    fun writeU16(data: ByteArray, offset: Int, value: Int) = ByteOps.writeU16(data, offset, value)
    fun writeU32(data: ByteArray, offset: Int, value: Long) = ByteOps.writeU32(data, offset, value)
    fun copyFromBuffer(buffer: ByteBuffer): ByteArray = ByteOps.copyFromBuffer(buffer)
}
