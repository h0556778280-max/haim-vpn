package com.example.vpn

import org.junit.Assert.*
import org.junit.Test

class FlowSnifferTest {

    private fun http(host: String, path: String) =
        "GET $path HTTP/1.1\r\nHost: $host\r\n\r\n".toByteArray(Charsets.US_ASCII)

    @Test fun port80ReadsHostAndPath() {
        val r = FlowSniffer.inspect(80, http("a.example.com", "/x/y"))
        assertEquals("a.example.com", r.host)
        assertEquals("/x/y", r.path)
        assertFalse(r.isTls)
        assertFalse(r.needMoreBytes)
    }

    @Test fun otherPortFallsBackToHttp() {
        val r = FlowSniffer.inspect(8080, http("b.example.com", "/"))
        assertEquals("b.example.com", r.host)
        assertFalse(r.isTls)
    }

    @Test fun port443WithHttpBytesYieldsNoHost() {
        val r = FlowSniffer.inspect(443, http("c.example.com", "/"))
        assertNull(r.host)
        assertFalse(r.isTls)
    }

    @Test fun partialHttpHeaderNeedsMoreBytes() {
        val r = FlowSniffer.inspect(80, "GET /a HTTP/1.1\r\nUser-Agent: x".toByteArray())
        assertNull(r.host)
        assertTrue(r.needMoreBytes)
    }

    @Test fun partialTlsRecordNeedsMoreBytes() {
        // TLS handshake record header announcing 200 bytes, only 10 present.
        val b = ByteArray(15)
        b[0] = 0x16; b[1] = 0x03; b[2] = 0x01; b[3] = 0; b[4] = 200.toByte(); b[5] = 0x01
        val r = FlowSniffer.inspect(443, b)
        assertTrue(r.needMoreBytes)
    }

    @Test fun unknownProtocolDoesNotWait() {
        val r = FlowSniffer.inspect(5222, "<stream:stream>".toByteArray())
        assertNull(r.host)
        assertFalse(r.needMoreBytes)
    }

    @Test fun logTargetAppendsPathOnlyWhenKnown() {
        assertEquals("h.com", FlowSniffer.logTarget("h.com", null))
        assertNull(FlowSniffer.logTarget(null, "/x"))
        assertTrue(FlowSniffer.logTarget("h.com", "/x")!!.startsWith("h.com/"))
    }
}
