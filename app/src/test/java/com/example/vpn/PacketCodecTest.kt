package com.example.vpn

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class PacketCodecTest {

    private val src4 = byteArrayOf(10, 0, 0, 2)
    private val dst4 = byteArrayOf(93, 184.toByte(), 216.toByte(), 34)
    private val src6 = ByteArray(16) { (it + 1).toByte() }
    private val dst6 = ByteArray(16) { (it + 20).toByte() }

    @Test
    fun tcpV4RoundTrip() {
        val payload = "hello".toByteArray()
        val raw = PacketParser.buildTcpPacket(
            4, src4, dst4, 40000, 443, 123456L, 99L,
            PacketParser.TCP_ACK or PacketParser.TCP_PSH,
            window = 1000, payload = payload, payloadLength = payload.size
        )
        val p = PacketParser.parse(raw, raw.size)!!
        assertEquals(4, p.ipVersion)
        assertEquals(PacketParser.PROTO_TCP, p.protocol)
        assertEquals(40000, p.srcPort)
        assertEquals(443, p.dstPort)
        assertEquals(123456L, p.tcpSeq)
        assertEquals(99L, p.tcpAck)
        assertEquals(1000, p.tcpWindow)
        assertEquals(payload.size, p.payloadLength)
        assertArrayEquals(payload, raw.copyOfRange(p.payloadOffset, p.payloadOffset + p.payloadLength))
        assertArrayEquals(src4, p.srcIp)
        assertArrayEquals(dst4, p.dstIp)
    }

    @Test
    fun tcpV6RoundTripWithMss() {
        val raw = PacketParser.buildTcpPacket(
            6, src6, dst6, 1234, 80, 0xFFFFFFF0L, 0L, PacketParser.TCP_SYN, mssOption = 1420
        )
        val p = PacketParser.parse(raw, raw.size)!!
        assertEquals(6, p.ipVersion)
        assertEquals(0xFFFFFFF0L, p.tcpSeq)
        assertEquals(0, p.payloadLength)
        assertEquals(40 + 24, p.payloadOffset)
    }

    @Test
    fun udpRoundTripAndIpv4ChecksumIsValid() {
        val payload = ByteArray(33) { it.toByte() } // odd length exercises checksum padding
        val raw = PacketParser.buildUdpPacket(4, src4, dst4, 5353, 53, payload)
        val p = PacketParser.parse(raw, raw.size)!!
        assertEquals(PacketParser.PROTO_UDP, p.protocol)
        assertEquals(33, p.payloadLength)
        // A correct IPv4 header checksum sums (with carry) to 0xFFFF.
        var sum = 0
        for (i in 0 until 20 step 2) sum += PacketParser.readU16(raw, i)
        while (sum ushr 16 != 0) sum = (sum and 0xFFFF) + (sum ushr 16)
        assertEquals(0xFFFF, sum)
    }

    @Test
    fun fragmentsAndTruncatedPacketsAreDropped() {
        val raw = PacketParser.buildUdpPacket(4, src4, dst4, 1, 2, ByteArray(4))
        val frag = raw.copyOf()
        frag[7] = 0x10 // non-zero fragment offset
        assertNull(PacketParser.parse(frag, frag.size))
        assertNull(PacketParser.parse(raw, 10))
        assertNull(PacketParser.parse(ByteArray(40), 40)) // version 0
    }

    private fun dnsQuery(name: String): ByteArray {
        val labels = name.split('.')
        val body = ArrayList<Byte>()
        for (l in labels) { body.add(l.length.toByte()); l.forEach { body.add(it.code.toByte()) } }
        body.add(0)
        val head = byteArrayOf(0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0)
        return head + body.toByteArray() + byteArrayOf(0, 1, 0, 1)
    }

    @Test
    fun dnsQueryDomainAndRefusedReply() {
        val q = dnsQuery("www.example.com")
        assertEquals("www.example.com", PacketParser.extractDnsQueryDomain(q, 0, q.size))
        val r = PacketParser.buildDnsRefusedPayload(q, 0, q.size)!!
        assertEquals(q.size, r.size)
        assertTrue((r[2].toInt() and 0x80) != 0) // QR
        assertEquals(5, r[3].toInt() and 0x0F)    // REFUSED
        assertNull(PacketParser.extractDnsQueryDomain(r, 0, r.size)) // responses are not queries
    }

    @Test
    fun dnsResponseMapsAnswersToQuestionName() {
        val q = dnsQuery("a.example.com")
        val answer = byteArrayOf(
            0xC0.toByte(), 0x0C, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4
        )
        val resp = q.copyOf()
        resp[2] = 0x81.toByte(); resp[3] = 0x80.toByte()
        resp[7] = 1 // ANCOUNT
        val msg = resp + answer
        assertEquals(
            listOf("1.2.3.4" to "a.example.com"),
            PacketParser.extractDnsResponseMappings(msg, 0, msg.size)
        )
    }

    @Test
    fun dnsPointerLoopTerminates() {
        val q = byteArrayOf(0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0xC0.toByte(), 0x0C, 0, 1, 0, 1)
        assertNull(PacketParser.extractDnsQueryDomain(q, 0, q.size))
    }

    @Test
    fun httpHostAndPath() {
        val req = "GET http://Example.com:8080/a/b?x=1 HTTP/1.1\r\nHost: Example.com:8080\r\nAccept: */*\r\n\r\n"
            .toByteArray()
        val r = PacketParser.extractHttpHostAndPath(req, 0, req.size)
        assertEquals("example.com" to "/a/b?x=1", r)
        assertEquals("example.com", PacketParser.extractHttpHost(req, 0, req.size))
        val notHttp = ByteArray(40) { 7 }
        assertNull(PacketParser.extractHttpHost(notHttp, 0, notHttp.size))
    }

    @Test
    fun tlsSniFromClientHello() {
        val host = "Secure.Example.org".toByteArray()
        val sniEntry = byteArrayOf(0) + shortBytes(host.size) + host
        val sniList = shortBytes(sniEntry.size) + sniEntry
        val ext = shortBytes(0) + shortBytes(sniList.size) + sniList
        val extensions = shortBytes(ext.size) + ext
        val hello = byteArrayOf(3, 3) + ByteArray(32) + byteArrayOf(0) + // version, random, sessionId len 0
            shortBytes(2) + byteArrayOf(0x13, 0x01) + // one cipher suite
            byteArrayOf(1, 0) + extensions // compression
        val handshake = byteArrayOf(1, 0) + shortBytes(hello.size) + hello
        val record = byteArrayOf(0x16, 3, 1) + shortBytes(handshake.size) + handshake
        assertEquals("secure.example.org", PacketParser.extractTlsSni(record, 0, record.size))
        // Truncated hello must never throw.
        for (cut in 0 until record.size) PacketParser.extractTlsSni(record, 0, cut)
        assertNotNull(record)
    }

    private fun shortBytes(v: Int) = byteArrayOf((v ushr 8).toByte(), v.toByte())
}
