package com.example.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Test

class IcmpEchoTest {

    private val app4 = byteArrayOf(10, 0, 0, 2)
    private val host4 = byteArrayOf(1, 1, 1, 1)
    private val app6 = ByteArray(16) { (it + 1).toByte() }
    private val host6 = ByteArray(16) { (it + 100).toByte() }

    private fun onesComplementSum(data: ByteArray, from: Int, length: Int, initial: Int = 0): Int {
        var sum = initial
        var i = from
        while (i + 1 < from + length) { sum += ((data[i].toInt() and 0xFF) shl 8) or (data[i + 1].toInt() and 0xFF); i += 2 }
        if (i < from + length) sum += (data[i].toInt() and 0xFF) shl 8
        while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        return sum
    }

    private fun echoMessage(type: Int, id: Int, seq: Int, data: ByteArray): ByteArray {
        val m = ByteArray(8 + data.size)
        m[0] = type.toByte()
        PacketParser.writeU16(m, 4, id)
        PacketParser.writeU16(m, 6, seq)
        System.arraycopy(data, 0, m, 8, data.size)
        return m
    }

    private fun request(ipVersion: Int, id: Int, seq: Int, data: ByteArray): Pair<ByteArray, PacketParser.ParsedPacket> {
        val type = if (ipVersion == 4) 8 else 128
        val raw = PacketBuilder.buildIcmpPacket(
            ipVersion,
            if (ipVersion == 4) app4 else app6,
            if (ipVersion == 4) host4 else host6,
            echoMessage(type, id, seq, data)
        )
        return raw to requireNotNull(PacketParser.parse(raw, raw.size)) { "echo request must parse" }
    }

    @Test
    fun `echo requests are parsed for both ip versions`() {
        for (v in listOf(4, 6)) {
            val (_, parsed) = request(v, 0x1234, 7, ByteArray(16) { it.toByte() })
            assertEquals(if (v == 4) PacketParser.PROTO_ICMP else PacketParser.PROTO_ICMPV6, parsed.protocol)
            assertEquals(24, parsed.payloadLength)
        }
    }

    @Test
    fun `other icmp messages and mismatched protocols are ignored`() {
        val reply = PacketBuilder.buildIcmpPacket(4, app4, host4, echoMessage(0, 1, 1, ByteArray(4)))
        assertNull(PacketParser.parse(reply, reply.size))
        val unreachable = PacketBuilder.buildIcmpPacket(4, app4, host4, echoMessage(3, 0, 0, ByteArray(4)))
        assertNull(PacketParser.parse(unreachable, unreachable.size))
        // a v6 echo type inside an IPv4 ICMP packet is not a ping
        val wrong = PacketBuilder.buildIcmpPacket(4, app4, host4, echoMessage(128, 1, 1, ByteArray(4)))
        assertNull(PacketParser.parse(wrong, wrong.size))
    }

    @Test
    fun `built icmpv4 packets carry a valid checksum`() {
        val raw = PacketBuilder.buildIcmpPacket(4, app4, host4, echoMessage(8, 1, 2, byteArrayOf(1, 2, 3)))
        assertEquals(0xFFFF, onesComplementSum(raw, 20, raw.size - 20))
        assertEquals(0xFFFF, onesComplementSum(raw, 0, 20))
    }

    @Test
    fun `built icmpv6 packets carry a valid pseudo header checksum`() {
        val raw = PacketBuilder.buildIcmpPacket(6, app6, host6, echoMessage(128, 1, 2, byteArrayOf(1, 2, 3, 4)))
        val length = raw.size - 40
        var pseudo = 0
        for (i in 0 until 16 step 2) {
            pseudo += ((app6[i].toInt() and 0xFF) shl 8) or (app6[i + 1].toInt() and 0xFF)
            pseudo += ((host6[i].toInt() and 0xFF) shl 8) or (host6[i + 1].toInt() and 0xFF)
        }
        pseudo += length + PacketParser.PROTO_ICMPV6
        assertEquals(0xFFFF, onesComplementSum(raw, 40, length, pseudo))
    }

    @Test
    fun `reply restores the apps identifier and sequence and swaps the addresses`() {
        for (v in listOf(4, 6)) {
            val data = ByteArray(10) { (it * 3).toByte() }
            val (raw, parsed) = request(v, 0xBEEF, 0x0042, data)
            // the kernel answered with its own identifier
            val kernelReply = echoMessage(if (v == 4) 0 else 129, 0x9999, 0x0042, data)

            val packet = assertNotNull(IcmpEcho.replyPacket(parsed, raw, kernelReply, kernelReply.size)).let {
                IcmpEcho.replyPacket(parsed, raw, kernelReply, kernelReply.size)!!
            }
            val ipLen = if (v == 4) 20 else 40
            assertEquals(0xBEEF, PacketParser.readU16(packet, ipLen + 4))
            assertEquals(0x0042, PacketParser.readU16(packet, ipLen + 6))
            assertEquals(if (v == 4) 0 else 129, packet[ipLen].toInt() and 0xFF)
            assertArrayEquals(data, packet.copyOfRange(ipLen + 8, packet.size))
            // addresses are swapped relative to the request
            val src = if (v == 4) packet.copyOfRange(12, 16) else packet.copyOfRange(8, 24)
            assertArrayEquals(if (v == 4) host4 else host6, src)
        }
    }

    @Test
    fun `replies that are not echo replies or are too short are dropped`() {
        val (raw, parsed) = request(4, 1, 1, ByteArray(4))
        val unreachable = echoMessage(3, 0, 0, ByteArray(4))
        assertNull(IcmpEcho.replyPacket(parsed, raw, unreachable, unreachable.size))
        assertNull(IcmpEcho.replyPacket(parsed, raw, ByteArray(4), 4))
    }

    @Test
    fun `request message to send keeps data and clears the checksum`() {
        val (raw, parsed) = request(4, 5, 6, byteArrayOf(9, 8, 7))
        val message = IcmpEcho.requestMessage(parsed, raw)
        assertEquals(0, message[2].toInt())
        assertEquals(0, message[3].toInt())
        assertArrayEquals(byteArrayOf(9, 8, 7), message.copyOfRange(8, message.size))
    }
}
