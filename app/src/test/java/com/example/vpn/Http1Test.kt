package com.example.vpn

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Assert.fail
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException

class Http1Test {

    private fun stream(text: String) = Http1.BufferedHttpStream(ByteArrayInputStream(text.toByteArray(Charsets.ISO_8859_1)))

    @Test
    fun readsHeaderBlockAndLeavesBodyUntouched() {
        val s = stream("POST /a HTTP/1.1\r\nHost: x.com\r\nContent-Length: 3\r\n\r\nabcEXTRA")
        val head = Http1.readHeaderBlock(s)!!
        assertTrue(head.headerText.endsWith("\r\n\r\n"))
        val out = ByteArrayOutputStream()
        Http1.copyExactBytes(s, out, 3)
        assertEquals("abc", out.toString("ISO-8859-1"))
    }

    @Test
    fun eofBeforeHeaderEndReturnsNull() {
        assertNull(Http1.readHeaderBlock(stream("GET / HTTP/1.1\r\nHost: x")))
    }

    @Test
    fun parsesRequestHead() {
        val head = Http1.readHeaderBlock(
            stream("GET https://H.com/p/q?x=1 HTTP/1.1\r\nHost: Other.com:8443\r\nConnection: close\r\nTransfer-Encoding: chunked\r\n\r\n")
        )!!
        val r = Http1.parseHttpRequestHead(head.headerText, "sni.com")
        assertEquals("GET", r.method)
        assertEquals("/p/q?x=1", r.path)
        assertEquals("other.com", r.host)
        assertTrue(r.isChunked)
        assertTrue(r.wantsClose)
    }

    @Test
    fun hostFallsBackToSniWhenMissing() {
        val r = Http1.parseHttpRequestHead("GET /x HTTP/1.0\r\n\r\n", "sni.com")
        assertEquals("sni.com", r.host)
        assertFalse(r.wantsClose)
    }

    @Test
    fun parsesResponseHead() {
        val r = Http1.parseHttpResponseHead("HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n")
        assertEquals(204, r.statusCode)
        assertEquals(0L, r.contentLength)
    }

    @Test
    fun chunkedBodyIsRelayedVerbatimIncludingTrailers() {
        val body = "4\r\nWiki\r\n5;ext=1\r\npedia\r\n0\r\nX-T: 1\r\n\r\n"
        val out = ByteArrayOutputStream()
        Http1.forwardChunkedBody(stream(body + "NEXT"), out)
        assertEquals(body, out.toString("ISO-8859-1"))
    }

    @Test
    fun truncatedBodiesAreErrorsNotSilentSuccess() {
        try {
            Http1.copyExactBytes(stream("ab"), ByteArrayOutputStream(), 5)
            fail("expected EOF")
        } catch (_: EOFException) {
        }
        try {
            Http1.forwardChunkedBody(stream("5\r\nab"), ByteArrayOutputStream())
            fail("expected EOF")
        } catch (_: EOFException) {
        }
    }

    @Test
    fun badChunkSizeIsRejected() {
        try {
            Http1.forwardChunkedBody(stream("zz\r\n"), ByteArrayOutputStream())
            fail("expected failure")
        } catch (_: IllegalStateException) {
        }
    }
}
