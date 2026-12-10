package com.example.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TcpClientEndpointTest {

    private val clientIp = byteArrayOf(10, 1, 10, 1)
    private val serverIp = byteArrayOf(93.toByte(), 184.toByte(), 216.toByte(), 34)

    private fun endpoint(
        clientIsn: Long = 1000L,
        serverIsn: Long = 5000L,
        window: Int = 65535
    ) = TcpClientEndpoint(4, clientIp, 40000, serverIp, 443, clientIsn, serverIsn, window)

    private fun parse(bytes: ByteArray): PacketParser.ParsedPacket =
        requireNotNull(PacketParser.parse(bytes, bytes.size)) { "packet must parse" }

    @Test
    fun `syn ack acknowledges client isn plus one and consumes one server sequence`() {
        val ep = endpoint(clientIsn = 1000L, serverIsn = 5000L)
        val pkt = parse(ep.synAck())
        assertEquals(PacketParser.TCP_SYN or PacketParser.TCP_ACK, pkt.tcpFlags)
        assertEquals(5000L, pkt.tcpSeq)
        assertEquals(1001L, pkt.tcpAck)
        assertEquals(5001L, ep.serverSeq)
        assertEquals(5001L, ep.lastAckedByClient)
        // Direction: from server to client
        assertEquals(443, pkt.srcPort)
        assertEquals(40000, pkt.dstPort)
    }

    @Test
    fun `in order payload is accepted and retransmission is rejected`() {
        val ep = endpoint(clientIsn = 1000L)
        assertTrue(ep.acceptPayload(1001L, 100))
        assertEquals(1101L, ep.clientNextSeq)
        assertEquals(100, ep.queuedBytes)
        // Same segment again (retransmission) and a gap (out of order) are both rejected
        assertFalse(ep.acceptPayload(1001L, 100))
        assertFalse(ep.acceptPayload(1500L, 100))
        assertEquals(1101L, ep.clientNextSeq)
        assertEquals(100, ep.queuedBytes)
    }

    @Test
    fun `advertised window shrinks with queued upload and recovers`() {
        val ep = endpoint()
        ep.acceptPayload(1001L, 40000)
        assertEquals(TcpClientEndpoint.MAX_RECV_WINDOW - 40000, ep.advertisedWindow())
        ep.onUpstreamWritten(40000)
        assertEquals(TcpClientEndpoint.MAX_RECV_WINDOW, ep.advertisedWindow())
        // Never negative
        ep.onUpstreamWritten(10)
        assertEquals(0, ep.queuedBytes)
    }

    @Test
    fun `window update is requested only after a small window reopens`() {
        val ep = endpoint()
        ep.acceptPayload(1001L, 50000)
        ep.ack() // advertises 15535 -> below half
        assertFalse(ep.needsWindowUpdate())
        ep.onUpstreamWritten(50000)
        assertTrue(ep.needsWindowUpdate())
        ep.ack()
        assertFalse(ep.needsWindowUpdate())
    }

    @Test
    fun `fin right after payload is accepted exactly once`() {
        val ep = endpoint(clientIsn = 1000L)
        // Segment carrying 10 bytes of data plus FIN: seq 1001
        assertTrue(ep.acceptPayload(1001L, 10))
        assertEquals(TcpClientEndpoint.FinResult.ACCEPTED, ep.onClientFin(1001L, 10))
        assertEquals(1012L, ep.clientNextSeq) // 1001 + 10 + FIN
        assertTrue(ep.clientFinReceived)
        // Retransmitted FIN segment
        assertFalse(ep.acceptPayload(1001L, 10))
        assertEquals(TcpClientEndpoint.FinResult.DUPLICATE, ep.onClientFin(1001L, 10))
        assertEquals(1012L, ep.clientNextSeq)
    }

    @Test
    fun `fin with a gap before it is ignored`() {
        val ep = endpoint(clientIsn = 1000L)
        // Data at 1001 was lost; FIN arrives at 1011 (after a 10 byte payload we never accepted)
        assertFalse(ep.acceptPayload(1011L, 10))
        assertEquals(TcpClientEndpoint.FinResult.IGNORED, ep.onClientFin(1011L, 10))
        assertFalse(ep.clientFinReceived)
        assertEquals(1001L, ep.clientNextSeq)
    }

    @Test
    fun `ack only moves forward including across sequence wraparound`() {
        val ep = endpoint(serverIsn = 0xFFFFFFF0L)
        ep.synAck() // serverSeq = 0xFFFFFFF1
        val seg = ByteArray(100)
        ep.dataSegments(seg, 0, 100) // serverSeq wraps to 0x55
        assertEquals(0x55L, ep.serverSeq)
        assertEquals(100L, ep.inFlight())

        assertTrue(ep.onClientAck(0x10L, 65535)) // acked through wrap point
        assertEquals(0x10L, ep.lastAckedByClient)
        // Stale / duplicate ACKs must not move the pointer backwards
        assertFalse(ep.onClientAck(0xFFFFFFF5L, 65535))
        assertFalse(ep.onClientAck(0x10L, 65535))
        assertEquals(0x10L, ep.lastAckedByClient)
        assertEquals(0x55L - 0x10L, ep.inFlight())
    }

    @Test
    fun `data is split into mss sized segments with contiguous sequence numbers`() {
        val ep = endpoint(serverIsn = 100L)
        ep.synAck()
        val payload = ByteArray(5000) { (it % 251).toByte() }
        val segments = ep.dataSegments(payload, 0, payload.size)

        val mss = ep.mss
        assertEquals((5000 + mss - 1) / mss, segments.size)

        var expectedSeq = 101L
        var total = 0
        val rebuilt = java.io.ByteArrayOutputStream()
        for (bytes in segments) {
            val p = parse(bytes)
            assertEquals(expectedSeq, p.tcpSeq)
            assertTrue(p.payloadLength in 1..mss)
            rebuilt.write(bytes, p.payloadOffset, p.payloadLength)
            expectedSeq = TcpSeq.add(expectedSeq, p.payloadLength.toLong())
            total += p.payloadLength
        }
        assertEquals(5000, total)
        assertEquals(expectedSeq, ep.serverSeq)
        assertTrue(payload.contentEquals(rebuilt.toByteArray()))
    }

    @Test
    fun `send room follows client window and in flight data`() {
        val ep = endpoint(serverIsn = 100L, window = 3000)
        ep.synAck()
        assertEquals(3000L, ep.sendRoom())
        ep.dataSegments(ByteArray(2000), 0, 2000)
        assertEquals(1000L, ep.sendRoom())
        assertFalse(ep.isClientWindowFull())
        ep.dataSegments(ByteArray(1000), 0, 1000)
        assertTrue(ep.isClientWindowFull())
        // Client acks everything and advertises a zero window: still full
        ep.onClientAck(ep.serverSeq, 0)
        assertTrue(ep.isClientWindowFull())
        ep.onClientAck(ep.serverSeq, 8000)
        assertEquals(8000L, ep.sendRoom())
    }

    @Test
    fun `fin consumes one server sequence number and carries fin flag`() {
        val ep = endpoint(serverIsn = 100L)
        ep.synAck()
        val before = ep.serverSeq
        val pkt = parse(ep.fin())
        assertTrue((pkt.tcpFlags and PacketParser.TCP_FIN) != 0)
        assertEquals(before, pkt.tcpSeq)
        assertEquals(TcpSeq.add(before, 1), ep.serverSeq)
    }

    @Test
    fun `rst for unknown syn acknowledges the syn`() {
        val synBytes = PacketParser.buildTcpPacket(
            ipVersion = 4, srcIp = clientIp, dstIp = serverIp, srcPort = 40000, dstPort = 443,
            seq = 777L, ack = 0L, flags = PacketParser.TCP_SYN
        )
        val rst = parse(TcpClientEndpoint.resetFor(parse(synBytes)))
        assertTrue((rst.tcpFlags and PacketParser.TCP_RST) != 0)
        assertEquals(778L, rst.tcpAck)
        assertEquals(40000, rst.dstPort)
        assertNotNull(rst)
    }

    @Test
    fun `ipv6 endpoint uses smaller mss`() {
        val ip6c = ByteArray(16) { it.toByte() }
        val ip6s = ByteArray(16) { (it + 100).toByte() }
        val ep = TcpClientEndpoint(6, ip6c, 1234, ip6s, 443, 10L, 20L, 65535)
        assertEquals(1420, ep.mss)
        val pkt = parse(ep.synAck())
        assertEquals(6, pkt.ipVersion)
    }
}
