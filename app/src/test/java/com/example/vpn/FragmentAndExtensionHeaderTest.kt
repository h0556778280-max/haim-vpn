package com.example.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class FragmentAndExtensionHeaderTest {

    private val src = byteArrayOf(10, 0, 0, 2)
    private val dst = byteArrayOf(8, 8, 8, 8)

    private fun udpDatagram(payload: ByteArray): ByteArray =
        PacketParser.buildUdpPacket(4, src, dst, 5000, 53, payload)

    /** Splits a whole IPv4 packet into fragments with the given payload sizes (multiples of 8 except the last). */
    private fun fragment(whole: ByteArray, id: Int, sizes: List<Int>): List<ByteArray> {
        val body = whole.copyOfRange(20, whole.size)
        var offset = 0
        return sizes.mapIndexed { index, size ->
            val piece = body.copyOfRange(offset, offset + size)
            val frag = ByteArray(20 + size)
            System.arraycopy(whole, 0, frag, 0, 20)
            PacketParser.writeU16(frag, 2, frag.size)
            PacketParser.writeU16(frag, 4, id)
            val more = if (index < sizes.lastIndex) 0x2000 else 0
            PacketParser.writeU16(frag, 6, more or (offset / 8))
            System.arraycopy(piece, 0, frag, 20, size)
            offset += size
            frag
        }
    }

    private fun payload(n: Int) = ByteArray(n) { (it * 7).toByte() }

    @Test
    fun `fragments in any order reassemble into the original datagram`() {
        val whole = udpDatagram(payload(100))
        val parts = fragment(whole, 7, listOf(48, 40, 20)) // 8 header + 100 payload = 108 body bytes
        for (order in listOf(listOf(0, 1, 2), listOf(2, 1, 0), listOf(1, 0, 2))) {
            val r = Ipv4Reassembler()
            var result: ByteArray? = null
            order.forEach { result = r.offer(parts[it], parts[it].size) ?: result }
            val out = assertNotNull(result).let { result!! }
            val parsed = PacketParser.parse(out, out.size)
            assertNotNull(parsed)
            assertEquals(5000, parsed!!.srcPort)
            assertEquals(53, parsed.dstPort)
            assertEquals(100, parsed.payloadLength)
            assertArrayEquals(payload(100), out.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + 100))
        }
    }

    @Test
    fun `incomplete datagram yields nothing and expires`() {
        var now = 0L
        val r = Ipv4Reassembler(clock = { now })
        val parts = fragment(udpDatagram(payload(100)), 9, listOf(48, 40, 20))
        assertNull(r.offer(parts[0], parts[0].size))
        now += 6_000
        assertNull(r.offer(parts[1], parts[1].size))
        // the first fragment expired, so even the last piece cannot complete it
        assertNull(r.offer(parts[2], parts[2].size))
    }

    @Test
    fun `overlapping fragments discard the datagram`() {
        val r = Ipv4Reassembler()
        val parts = fragment(udpDatagram(payload(100)), 3, listOf(48, 40, 20))
        assertNull(r.offer(parts[0], parts[0].size))
        val overlap = parts[0].copyOf()
        assertNull(r.offer(overlap, overlap.size))
        assertNull(r.offer(parts[1], parts[1].size))
        assertNull(r.offer(parts[2], parts[2].size))
    }

    @Test
    fun `different ids never mix`() {
        val r = Ipv4Reassembler()
        val a = fragment(udpDatagram(payload(100)), 1, listOf(48, 40, 20))
        val b = fragment(udpDatagram(payload(100)), 2, listOf(48, 40, 20))
        assertNull(r.offer(a[0], a[0].size))
        assertNull(r.offer(b[1], b[1].size))
        assertNull(r.offer(a[2], a[2].size))
        assertNull(r.offer(b[0], b[0].size))
    }

    @Test
    fun `isFragment recognises fragments only`() {
        val whole = udpDatagram(payload(10))
        assertFalse(Ipv4Reassembler.isFragment(whole, whole.size))
        val frag = fragment(udpDatagram(payload(100)), 1, listOf(48, 40, 20))[0]
        assertTrue(Ipv4Reassembler.isFragment(frag, frag.size))
    }

    // ---- IPv6 extension headers -----------------------------------------------------------------

    private val src6 = ByteArray(16) { 1 }
    private val dst6 = ByteArray(16) { 2 }

    /** Wraps a v6 UDP packet's transport part behind the given extension headers (each 8 bytes, chained). */
    private fun v6WithExtensions(vararg headerTypes: Int): ByteArray {
        val plain = PacketParser.buildUdpPacket(6, src6, dst6, 4000, 53, payload(20))
        val transport = plain.copyOfRange(40, plain.size)
        val ext = ByteArray(8 * headerTypes.size)
        headerTypes.forEachIndexed { i, _ ->
            val next = if (i == headerTypes.lastIndex) PacketParser.PROTO_UDP else headerTypes[i + 1]
            ext[i * 8] = next.toByte()
            ext[i * 8 + 1] = 0 // length: (0 + 1) * 8 bytes
        }
        val out = ByteArray(40 + ext.size + transport.size)
        System.arraycopy(plain, 0, out, 0, 40)
        System.arraycopy(ext, 0, out, 40, ext.size)
        System.arraycopy(transport, 0, out, 40 + ext.size, transport.size)
        out[6] = headerTypes[0].toByte()
        PacketParser.writeU16(out, 4, ext.size + transport.size)
        return out
    }

    @Test
    fun `ipv6 hop by hop and destination options are skipped`() {
        val pkt = v6WithExtensions(0, 60)
        val parsed = PacketParser.parse(pkt, pkt.size)
        assertNotNull(parsed)
        assertEquals(4000, parsed!!.srcPort)
        assertEquals(53, parsed.dstPort)
        assertEquals(20, parsed.payloadLength)
    }

    /** Builds IPv6 fragments of a UDP datagram: hop-by-hop header + fragment header + piece of the transport part. */
    private fun v6Fragments(sizes: List<Int>, id: Int): List<ByteArray> {
        val plain = PacketParser.buildUdpPacket(6, src6, dst6, 4000, 53, payload(100))
        val transport = plain.copyOfRange(40, plain.size) // 108 bytes
        var offset = 0
        return sizes.mapIndexed { index, size ->
            val hopByHop = ByteArray(8).also { it[0] = 44; it[1] = 0 } // next = fragment header
            val frag = ByteArray(8)
            frag[0] = PacketParser.PROTO_UDP.toByte()
            val more = if (index < sizes.lastIndex) 1 else 0
            PacketParser.writeU16(frag, 2, (offset / 8 shl 3) or more)
            PacketParser.writeU32(frag, 4, id.toLong())
            val out = ByteArray(40 + 8 + 8 + size)
            System.arraycopy(plain, 0, out, 0, 40)
            out[6] = 0 // hop-by-hop first
            System.arraycopy(hopByHop, 0, out, 40, 8)
            System.arraycopy(frag, 0, out, 48, 8)
            System.arraycopy(transport, offset, out, 56, size)
            PacketParser.writeU16(out, 4, 16 + size)
            offset += size
            out
        }
    }

    @Test
    fun `ipv6 fragments in any order reassemble and parse`() {
        val parts = v6Fragments(listOf(48, 40, 20), id = 77)
        for (order in listOf(listOf(0, 1, 2), listOf(2, 0, 1), listOf(1, 2, 0))) {
            val r = Ipv6Reassembler()
            var result: ByteArray? = null
            order.forEach { assertTrue(Ipv6Reassembler.isFragment(parts[it], parts[it].size)); result = r.offer(parts[it], parts[it].size) ?: result }
            val out = result!!
            val parsed = PacketParser.parse(out, out.size)
            assertNotNull(parsed)
            assertEquals(4000, parsed!!.srcPort)
            assertEquals(100, parsed.payloadLength)
            assertArrayEquals(payload(100), out.copyOfRange(parsed.payloadOffset, parsed.payloadOffset + 100))
        }
    }

    @Test
    fun `ipv6 overlap expiry and mixed ids never complete`() {
        val a = v6Fragments(listOf(48, 40, 20), id = 1)
        val b = v6Fragments(listOf(48, 40, 20), id = 2)
        val r = Ipv6Reassembler()
        assertNull(r.offer(a[0], a[0].size))
        assertNull(r.offer(b[1], b[1].size))
        assertNull(r.offer(a[2], a[2].size))

        val overlap = Ipv6Reassembler()
        assertNull(overlap.offer(a[0], a[0].size))
        assertNull(overlap.offer(a[0], a[0].size))
        assertNull(overlap.offer(a[1], a[1].size))
        assertNull(overlap.offer(a[2], a[2].size))

        var now = 0L
        val expiring = Ipv6Reassembler(clock = { now })
        assertNull(expiring.offer(a[0], a[0].size))
        now += 6_000
        assertNull(expiring.offer(a[1], a[1].size))
        assertNull(expiring.offer(a[2], a[2].size))
    }

    @Test
    fun `atomic and plain ipv6 packets are not treated as fragments`() {
        val atomic = v6WithExtensions(44)
        assertFalse(Ipv6Reassembler.isFragment(atomic, atomic.size))
        val plain = PacketParser.buildUdpPacket(6, src6, dst6, 1, 2, payload(5))
        assertFalse(Ipv6Reassembler.isFragment(plain, plain.size))
    }

    @Test
    fun `ipv6 real fragment header is rejected but an atomic one is accepted`() {
        val atomic = v6WithExtensions(44)
        assertNotNull(PacketParser.parse(atomic, atomic.size))

        val fragmented = v6WithExtensions(44)
        fragmented[42] = 0x00; fragmented[43] = 0x09 // offset 1, more fragments
        assertNull(PacketParser.parse(fragmented, fragmented.size))
    }

    @Test
    fun `ipv6 truncated or endless extension chains are rejected`() {
        val pkt = v6WithExtensions(0, 0, 0, 0, 0, 0, 0, 0, 0, 0) // more than the allowed chain length
        assertNull(PacketParser.parse(pkt, pkt.size))
        val truncated = v6WithExtensions(0)
        assertNull(PacketParser.parse(truncated, 44))
    }

    // ---- Unsupported protocols ---------------------------------------------------------------------

    private fun ipv4WithProtocol(protocol: Int): ByteArray {
        val p = ByteArray(40)
        p[0] = 0x45
        PacketParser.writeU16(p, 2, p.size)
        p[9] = protocol.toByte()
        System.arraycopy(src, 0, p, 12, 4)
        System.arraycopy(dst, 0, p, 16, 4)
        return p
    }

    @Test
    fun `unsupported protocols are reported but relayable and ignored ones are not`() {
        assertEquals(50, PacketParser.unsupportedProtocol(ipv4WithProtocol(50), 40)) // ESP
        assertEquals(47, PacketParser.unsupportedProtocol(ipv4WithProtocol(47), 40)) // GRE
        assertEquals(132, PacketParser.unsupportedProtocol(ipv4WithProtocol(132), 40)) // SCTP
        for (quiet in listOf(1, 2, 6, 17)) {
            assertEquals(-1, PacketParser.unsupportedProtocol(ipv4WithProtocol(quiet), 40))
        }
        assertEquals(-1, PacketParser.unsupportedProtocol(ByteArray(10), 10))
    }

    @Test
    fun `unsupported ipv6 protocols are found behind extension headers`() {
        val pkt = v6WithExtensions(0, 60)
        pkt[40 + 8] = 50 // the last extension header now points at ESP
        assertEquals(50, PacketParser.unsupportedProtocol(pkt, pkt.size))
        val udp = v6WithExtensions(0)
        assertEquals(-1, PacketParser.unsupportedProtocol(udp, udp.size))
    }

    @Test
    fun `protocol names are readable`() {
        assertEquals("ESP", PacketParser.protocolName(50))
        assertEquals("IP-99", PacketParser.protocolName(99))
    }
}
