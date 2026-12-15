package com.example.vpn

import com.example.vpn.ByteOps.writeU16
import com.example.vpn.ByteOps.writeU32
import com.example.vpn.PacketParser.PROTO_TCP
import com.example.vpn.PacketParser.PROTO_UDP
import com.example.vpn.PacketParser.TCP_SYN

/** Builds IPv4/IPv6 TCP and UDP packets with correct checksums. */
internal object PacketBuilder {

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
    ): ByteArray {
        val ipHeaderLen = if (ipVersion == 4) 20 else 40
        val isSyn = (flags and TCP_SYN) != 0
        val writeMss = mssOption != null && isSyn
        val writeScale = windowScaleOption != null && isSyn
        // MSS = 4 bytes; window scale = NOP + kind + length + shift = 4 bytes (keeps 32-bit alignment).
        val tcpOptionsLen = (if (writeMss) 4 else 0) + (if (writeScale) 4 else 0)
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

        var option = t + 20
        if (writeMss) {
            out[option] = 0x02
            out[option + 1] = 0x04
            writeU16(out, option + 2, mssOption!!)
            option += 4
        }
        if (writeScale) {
            out[option] = 0x01 // NOP
            out[option + 1] = 0x03
            out[option + 2] = 0x03
            out[option + 3] = windowScaleOption!!.coerceIn(0, 14).toByte()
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

    /**
     * Wraps an ICMP / ICMPv6 [message] (checksum field at bytes 2..3 left zero) into an IP packet and fills in
     * the checksum: ICMPv4 covers the message only, ICMPv6 also covers the IPv6 pseudo-header.
     */
    fun buildIcmpPacket(ipVersion: Int, srcIp: ByteArray, dstIp: ByteArray, message: ByteArray): ByteArray {
        val ipHeaderLen = if (ipVersion == 4) 20 else 40
        val protocol = if (ipVersion == 4) PacketParser.PROTO_ICMP else PacketParser.PROTO_ICMPV6
        val out = ByteArray(ipHeaderLen + message.size)
        if (ipVersion == 4) {
            writeIpv4Header(out, out.size, protocol, srcIp, dstIp)
        } else {
            writeIpv6Header(out, message.size, protocol, srcIp, dstIp)
        }
        System.arraycopy(message, 0, out, ipHeaderLen, message.size)
        val checksum = if (ipVersion == 4) {
            computeOnesComplementChecksum(out, ipHeaderLen, message.size, initialSum = 0)
        } else {
            computeTransportChecksum(6, protocol, srcIp, dstIp, out, ipHeaderLen, message.size)
        }
        writeU16(out, ipHeaderLen + 2, checksum)
        return out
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
}
