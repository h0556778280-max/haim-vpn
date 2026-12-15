package com.example.vpn

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PayloadSnifferTest {

    private fun clientHelloHeader(recordLen: Int): ByteArray {
        // 0x16 handshake, TLS 1.x, record length, 0x01 ClientHello
        return byteArrayOf(0x16, 0x03, 0x01, (recordLen shr 8).toByte(), recordLen.toByte(), 0x01)
    }

    @Test
    fun `truncated client hello needs more bytes`() {
        val partial = clientHelloHeader(600) + ByteArray(100)
        assertTrue(PayloadSniffer.isIncompleteTlsOrHttpHeader(partial))
    }

    @Test
    fun `complete client hello record does not need more bytes`() {
        val complete = clientHelloHeader(200) + ByteArray(5 + 200 - 6)
        assertFalse(PayloadSniffer.isIncompleteTlsOrHttpHeader(complete))
    }

    @Test
    fun `http request without terminating blank line needs more bytes`() {
        val partial = "GET /index.html HTTP/1.1\r\nHost: example.com\r\n".toByteArray()
        assertTrue(PayloadSniffer.isIncompleteTlsOrHttpHeader(partial))
    }

    @Test
    fun `complete http headers do not need more bytes`() {
        val complete = "GET / HTTP/1.1\r\nHost: example.com\r\n\r\n".toByteArray()
        assertFalse(PayloadSniffer.isIncompleteTlsOrHttpHeader(complete))
    }

    @Test
    fun `unknown protocol never waits`() {
        assertFalse(PayloadSniffer.isIncompleteTlsOrHttpHeader("SSH-2.0-OpenSSH".toByteArray()))
        assertFalse(PayloadSniffer.isIncompleteTlsOrHttpHeader(ByteArray(0)))
    }

    @Test
    fun `inspection is abandoned once the byte limit is reached`() {
        val big = clientHelloHeader(60000) + ByteArray(PayloadSniffer.MAX_INSPECT_BYTES)
        assertFalse(PayloadSniffer.isIncompleteTlsOrHttpHeader(big))
    }
}
