package com.example.vpn

import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream

/** HTTP/1.x message framing used by the HTTPS path proxy: head parsing and body relaying. */
internal object Http1 {

    internal data class HeaderBlock(val rawBytes: ByteArray, val headerText: String)

    internal data class ParsedRequestHead(
        val method: String,
        val path: String,
        val host: String,
        val contentLength: Long?,
        val isChunked: Boolean,
        val wantsClose: Boolean
    )

    internal data class ParsedResponseHead(
        val statusCode: Int,
        val contentLength: Long?,
        val isChunked: Boolean,
        val wantsClose: Boolean
    )

    internal class BufferedHttpStream(private val input: InputStream) {
        private val buf = ByteArray(16384)
        private var pos = 0
        private var len = 0

        fun readByte(): Int {
            if (pos >= len) {
                pos = 0
                len = input.read(buf)
                if (len <= 0) return -1
            }
            return buf[pos++].toInt() and 0xFF
        }

        fun read(dest: ByteArray, off: Int, maxLen: Int): Int {
            if (pos < len) {
                val avail = minOf(maxLen, len - pos)
                System.arraycopy(buf, pos, dest, off, avail)
                pos += avail
                return avail
            }
            return input.read(dest, off, maxLen)
        }
    }

    fun readHeaderBlock(stream: BufferedHttpStream): HeaderBlock? {
        val out = ByteArrayOutputStream(1024)
        var state = 0 // track \r\n\r\n or \n\n
        var lfState = 0
        while (out.size() < 65536) {
            val b = stream.readByte()
            if (b < 0) {
                return null
            }
            out.write(b)
            when (b) {
                '\r'.code -> state = if (state == 0 || state == 2) state + 1 else 1
                '\n'.code -> {
                    state = if (state == 1 || state == 3) state + 1 else 0
                    lfState++
                    if (state == 4 || lfState == 2) {
                        val raw = out.toByteArray()
                        return HeaderBlock(raw, String(raw, Charsets.ISO_8859_1))
                    }
                }
                else -> {
                    state = 0
                    lfState = 0
                }
            }
        }
        return null
    }

    fun parseHttpRequestHead(headerText: String, fallbackHost: String): ParsedRequestHead {
        val lines = headerText.split('\n')
        val firstLine = lines.firstOrNull()?.trim().orEmpty()
        val parts = firstLine.split(' ')
        val method = parts.getOrNull(0).orEmpty().ifEmpty { "GET" }
        val rawTarget = parts.getOrNull(1).orEmpty().ifEmpty { "/" }
        val path = if (rawTarget.startsWith("http://", ignoreCase = true) || rawTarget.startsWith("https://", ignoreCase = true)) {
            val schemeEnd = rawTarget.indexOf("://") + 3
            val slashIdx = rawTarget.indexOf('/', schemeEnd)
            if (slashIdx >= 0) rawTarget.substring(slashIdx) else "/"
        } else {
            rawTarget
        }

        var host = fallbackHost
        var contentLength: Long? = null
        var isChunked = false
        var wantsClose = false

        for (i in 1 until lines.size) {
            val line = lines[i].trim()
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            when (name) {
                "host" -> {
                    val portIdx = value.indexOf(':')
                    val h = (if (portIdx > 0) value.substring(0, portIdx) else value).lowercase()
                    if (h.isNotEmpty()) host = h
                }
                "content-length" -> contentLength = value.toLongOrNull()?.coerceAtLeast(0L)
                "transfer-encoding" -> if (value.contains("chunked", ignoreCase = true)) isChunked = true
                "connection" -> if (value.contains("close", ignoreCase = true)) wantsClose = true
            }
        }
        return ParsedRequestHead(method, path, host, contentLength, isChunked, wantsClose)
    }

    fun parseHttpResponseHead(headerText: String): ParsedResponseHead {
        val lines = headerText.split('\n')
        val firstLine = lines.firstOrNull()?.trim().orEmpty()
        val statusCode = firstLine.split(' ').getOrNull(1)?.toIntOrNull() ?: 200

        var contentLength: Long? = null
        var isChunked = false
        var wantsClose = false

        for (i in 1 until lines.size) {
            val line = lines[i].trim()
            if (line.isEmpty()) break
            val colon = line.indexOf(':')
            if (colon <= 0) continue
            val name = line.substring(0, colon).trim().lowercase()
            val value = line.substring(colon + 1).trim()
            when (name) {
                "content-length" -> contentLength = value.toLongOrNull()?.coerceAtLeast(0L)
                "transfer-encoding" -> if (value.contains("chunked", ignoreCase = true)) isChunked = true
                "connection" -> if (value.contains("close", ignoreCase = true)) wantsClose = true
            }
        }
        return ParsedResponseHead(statusCode, contentLength, isChunked, wantsClose)
    }

    fun forwardEntityBody(
        stream: BufferedHttpStream,
        out: OutputStream,
        contentLength: Long?,
        isChunked: Boolean,
        isConnectionCloseFallback: Boolean
    ) {
        when {
            isChunked -> forwardChunkedBody(stream, out)
            contentLength != null && contentLength > 0L -> copyExactBytes(stream, out, contentLength)
            isConnectionCloseFallback -> copyUntilEof(stream, out)
        }
    }

    fun forwardChunkedBody(stream: BufferedHttpStream, out: OutputStream) {
        while (true) {
            val line = readLineWithCrlf(stream) ?: throw EOFException("Unexpected EOF in chunk header")
            out.write(line)
            val sizeToken = String(line, Charsets.US_ASCII).trim().substringBefore(';').trim()
            val chunkSize = sizeToken.toLongOrNull(16) ?: throw IllegalStateException("Bad chunk size: $sizeToken")
            if (chunkSize == 0L) {
                // Relay trailers until blank line
                while (true) {
                    val trailer = readLineWithCrlf(stream) ?: break
                    out.write(trailer)
                    if (trailer.size <= 2) break
                }
                break
            }
            copyExactBytes(stream, out, chunkSize)
            val crlf = readLineWithCrlf(stream) ?: throw EOFException("Unexpected EOF after chunk body")
            out.write(crlf)
        }
    }

    fun readLineWithCrlf(stream: BufferedHttpStream): ByteArray? {
        val out = ByteArrayOutputStream(64)
        while (out.size() < 8192) {
            val b = stream.readByte()
            if (b < 0) return null
            out.write(b)
            if (b == '\n'.code) return out.toByteArray()
        }
        return out.toByteArray()
    }

    fun copyExactBytes(stream: BufferedHttpStream, out: OutputStream, count: Long) {
        val buf = ByteArray(16384)
        var remaining = count
        while (remaining > 0L) {
            val toRead = minOf(buf.size.toLong(), remaining).toInt()
            val n = stream.read(buf, 0, toRead)
            if (n <= 0) throw EOFException("Truncated HTTP body ($remaining remaining)")
            out.write(buf, 0, n)
            remaining -= n.toLong()
        }
    }

    fun copyUntilEof(stream: BufferedHttpStream, out: OutputStream) {
        val buf = ByteArray(16384)
        while (true) {
            val n = stream.read(buf, 0, buf.size)
            if (n <= 0) break
            out.write(buf, 0, n)
            out.flush()
        }
    }
}
