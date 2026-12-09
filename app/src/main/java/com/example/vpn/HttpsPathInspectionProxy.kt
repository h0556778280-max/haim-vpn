package com.example.vpn

import android.net.VpnService
import android.os.Build
import com.example.data.model.NetworkContext
import com.example.data.repository.FirewallRepository
import com.example.domain.FlowVerdict
import com.example.domain.RuleEvaluator
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.ExecutorService
import java.util.concurrent.Executors
import java.util.concurrent.atomic.AtomicBoolean
import javax.net.ssl.SNIHostName
import javax.net.ssl.SSLSocket

/**
 * On-demand local TLS proxy used ONLY for connections where [RuleEvaluator.evaluate] returns
 * [FlowVerdict.INSPECT_HTTPS_PATH]. Normal domains never pass through this proxy.
 */
class HttpsPathInspectionProxy(
    private val vpnService: VpnService,
    private val repository: FirewallRepository,
    private val networkDetector: NetworkDetector,
    private val caManager: LocalCaManager,
    private val onDecisionLogged: (
        uid: Int,
        packageName: String?,
        appLabel: String,
        dstIp: String,
        dstPort: Int,
        domainOrUrl: String,
        allowed: Boolean,
        reason: String,
        netCtx: NetworkContext
    ) -> Unit
) {
    data class MitmTarget(
        val uid: Int,
        val packageName: String?,
        val appLabel: String,
        val dstAddress: InetAddress,
        val dstIpStr: String,
        val dstPort: Int,
        val sniHost: String,
        val netCtx: NetworkContext
    )

    private val running = AtomicBoolean(false)
    private val pendingTargets = ConcurrentHashMap<Int, MitmTarget>()
    private var serverSocket: ServerSocket? = null
    private var acceptThread: Thread? = null
    private var workerPool: ExecutorService? = null

    @Volatile
    var proxyPort: Int = -1
        private set

    fun start(): Int {
        if (running.get() && proxyPort > 0) return proxyPort
        if (!running.compareAndSet(false, true)) return proxyPort

        caManager.getOrCreateCa()
        val ss = ServerSocket(0, 64, InetAddress.getLoopbackAddress())
        serverSocket = ss
        proxyPort = ss.localPort
        workerPool = Executors.newCachedThreadPool { r ->
            Thread(r, "NetWall-HttpsPathWorker").apply { isDaemon = true }
        }
        acceptThread = Thread({ runAcceptLoop(ss) }, "NetWall-HttpsPathAccept").apply {
            isDaemon = true
            start()
        }
        return proxyPort
    }

    fun registerPendingTarget(clientLoopbackPort: Int, target: MitmTarget) {
        pendingTargets[clientLoopbackPort] = target
    }

    fun removePendingTarget(clientLoopbackPort: Int) {
        pendingTargets.remove(clientLoopbackPort)
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        proxyPort = -1
        pendingTargets.clear()
        runCatching { serverSocket?.close() }
        serverSocket = null
        acceptThread?.interrupt()
        acceptThread = null
        workerPool?.shutdownNow()
        workerPool = null
    }

    private fun runAcceptLoop(ss: ServerSocket) {
        while (running.get()) {
            val clientSock = try {
                ss.accept()
            } catch (_: Exception) {
                break
            }
            val target = pendingTargets.remove(clientSock.port)
            if (target == null) {
                runCatching { clientSock.close() }
                continue
            }
            val pool = workerPool
            if (pool == null || pool.isShutdown) {
                runCatching { clientSock.close() }
                continue
            }
            pool.execute {
                handleMitmSession(clientSock, target)
            }
        }
    }

    private fun handleMitmSession(clientSock: Socket, target: MitmTarget) {
        var clientSsl: SSLSocket? = null
        var upstreamSsl: SSLSocket? = null
        var rawUpstream: Socket? = null
        try {
            clientSock.tcpNoDelay = true
            clientSock.soTimeout = 30_000

            val serverCtx = caManager.getServerSslContext(target.sniHost)
            clientSsl = (serverCtx.socketFactory.createSocket(clientSock, null, clientSock.port, true) as SSLSocket).apply {
                useClientMode = false
                soTimeout = 30_000
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                    val params = sslParameters
                    params.applicationProtocols = arrayOf("http/1.1")
                    sslParameters = params
                }
            }

            try {
                clientSsl.startHandshake()
            } catch (_: Exception) {
                val reason = if (!caManager.isCaInstalledInAndroidStore()) {
                    "נחסם: נדרשת התקנת תעודת NetWall כדי לפענח נתיב (${target.sniHost})"
                } else {
                    "נחסם: האפליקציה דוחה פענוח תעבורה (${target.sniHost})"
                }
                onDecisionLogged(
                    target.uid,
                    target.packageName,
                    target.appLabel,
                    target.dstIpStr,
                    target.dstPort,
                    target.sniHost,
                    false,
                    reason,
                    networkDetector.getCurrentContext()
                )
                return
            }

            val rawSocket = Socket()
            rawUpstream = rawSocket
            if (!vpnService.protect(rawSocket)) throw java.io.IOException("protect() failed")
            rawSocket.tcpNoDelay = true
            rawSocket.connect(InetSocketAddress(target.dstAddress, target.dstPort), 12_000)

            upstreamSsl = (caManager.upstreamSslSocketFactory.createSocket(
                rawSocket,
                target.sniHost,
                target.dstPort,
                true
            ) as SSLSocket).apply {
                soTimeout = 30_000
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.N) {
                    val params = sslParameters
                    params.endpointIdentificationAlgorithm = "HTTPS"
                    params.serverNames = listOf(SNIHostName(target.sniHost))
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
                        params.applicationProtocols = arrayOf("http/1.1")
                    }
                    sslParameters = params
                }
            }
            upstreamSsl.startHandshake()

            val clientStream = BufferedHttpStream(clientSsl.inputStream)
            val clientOut = clientSsl.outputStream
            val upstreamStream = BufferedHttpStream(upstreamSsl.inputStream)
            val upstreamOut = upstreamSsl.outputStream

            while (running.get()) {
                val reqHead = readHeaderBlock(clientStream) ?: break
                val reqParsed = parseHttpRequestHead(reqHead.headerText, target.sniHost)
                val netCtxNow = networkDetector.getCurrentContext()

                val eval = repository.ruleEvaluator.evaluate(
                    packageName = target.packageName,
                    domain = reqParsed.host,
                    destinationPort = target.dstPort,
                    isTcpSynPhase = false,
                    networkContext = netCtxNow,
                    path = reqParsed.path
                )

                val displayUrl = "${reqParsed.host}${RuleEvaluator.normalizeRequestPath(reqParsed.path)}"
                if (eval.verdict == FlowVerdict.BLOCK) {
                    onDecisionLogged(
                        target.uid,
                        target.packageName,
                        target.appLabel,
                        target.dstIpStr,
                        target.dstPort,
                        displayUrl,
                        false,
                        eval.reason,
                        netCtxNow
                    )
                    writeForbiddenResponse(clientOut, displayUrl)
                    break
                }

                onDecisionLogged(
                    target.uid,
                    target.packageName,
                    target.appLabel,
                    target.dstIpStr,
                    target.dstPort,
                    displayUrl,
                    true,
                    eval.reason,
                    netCtxNow
                )

                // Forward request headers + any request body upstream
                upstreamOut.write(reqHead.rawBytes)
                forwardEntityBody(
                    stream = clientStream,
                    out = upstreamOut,
                    contentLength = reqParsed.contentLength,
                    isChunked = reqParsed.isChunked,
                    isConnectionCloseFallback = false
                )
                upstreamOut.flush()

                // Read and relay upstream response(s) (handle 100 Continue / 101 Upgrade + final response)
                var closeAfterResponse = reqParsed.wantsClose
                var upgradedTunnel = false
                while (true) {
                    val respHead = readHeaderBlock(upstreamStream)
                        ?: run {
                            closeAfterResponse = true
                            null
                        }
                        ?: break
                    val respParsed = parseHttpResponseHead(respHead.headerText)
                    clientOut.write(respHead.rawBytes)
                    clientOut.flush()

                    if (respParsed.statusCode == 101) {
                        upgradedTunnel = true
                        break
                    }
                    if (respParsed.statusCode in 100..199) {
                        continue
                    }

                    val bodyless = reqParsed.method.equals("HEAD", ignoreCase = true) ||
                        respParsed.statusCode == 204 ||
                        respParsed.statusCode == 304

                    if (!bodyless) {
                        if (respParsed.isChunked) {
                            forwardChunkedBody(upstreamStream, clientOut)
                        } else if (respParsed.contentLength != null) {
                            if (respParsed.contentLength > 0L) {
                                copyExactBytes(upstreamStream, clientOut, respParsed.contentLength)
                            }
                        } else {
                            // Connection-delimited response
                            copyUntilEof(upstreamStream, clientOut)
                            closeAfterResponse = true
                        }
                    }
                    clientOut.flush()
                    if (respParsed.wantsClose) closeAfterResponse = true
                    break
                }

                if (upgradedTunnel) {
                    bridgeBiDirectional(clientStream, clientOut, upstreamStream, upstreamOut)
                    break
                }
                if (closeAfterResponse) break
            }
        } catch (_: Exception) {
            // Normal termination or peer reset
        } finally {
            runCatching { clientSsl?.close() }
            runCatching { upstreamSsl?.close() }
            runCatching { rawUpstream?.close() }
            runCatching { clientSock.close() }
        }
    }

    private fun escapeHtml(text: String): String = buildString(text.length) {
        for (c in text) when (c) {
            '&' -> append("&amp;")
            '<' -> append("&lt;")
            '>' -> append("&gt;")
            '"' -> append("&quot;")
            '\'' -> append("&#39;")
            else -> append(c)
        }
    }

    private fun writeForbiddenResponse(out: OutputStream, blockedUrl: String) {
        val body = """
            <!DOCTYPE html><html dir="rtl" lang="he"><head><meta charset="utf-8"><title>נחסם</title></head>
            <body style="font-family:sans-serif;text-align:center;padding:32px;background:#101418;color:#f1f5f9;">
            <h2>הכתובת נחסמה על ידי חומת הרשת</h2>
            <p dir="ltr" style="color:#f87171;">${escapeHtml(blockedUrl)}</p>
            </body></html>
        """.trimIndent().toByteArray(Charsets.UTF_8)
        val headers = (
            "HTTP/1.1 403 Forbidden\r\n" +
                "Content-Type: text/html; charset=utf-8\r\n" +
                "Content-Length: ${body.size}\r\n" +
                "Connection: close\r\n\r\n"
            ).toByteArray(Charsets.US_ASCII)
        runCatching {
            out.write(headers)
            out.write(body)
            out.flush()
        }
    }

    private fun bridgeBiDirectional(
        clientIn: BufferedHttpStream,
        clientOut: OutputStream,
        upstreamIn: BufferedHttpStream,
        upstreamOut: OutputStream
    ) {
        val t = Thread({
            runCatching {
                copyUntilEof(upstreamIn, clientOut)
                clientOut.flush()
            }
        }, "NetWall-MitmTunnelDown").apply { isDaemon = true; start() }

        runCatching {
            copyUntilEof(clientIn, upstreamOut)
            upstreamOut.flush()
        }
        runCatching { t.join(500L) }
    }

    private data class HeaderBlock(val rawBytes: ByteArray, val headerText: String)

    private data class ParsedRequestHead(
        val method: String,
        val path: String,
        val host: String,
        val contentLength: Long?,
        val isChunked: Boolean,
        val wantsClose: Boolean
    )

    private data class ParsedResponseHead(
        val statusCode: Int,
        val contentLength: Long?,
        val isChunked: Boolean,
        val wantsClose: Boolean
    )

    private class BufferedHttpStream(private val input: InputStream) {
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

    private fun readHeaderBlock(stream: BufferedHttpStream): HeaderBlock? {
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

    private fun parseHttpRequestHead(headerText: String, fallbackHost: String): ParsedRequestHead {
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

    private fun parseHttpResponseHead(headerText: String): ParsedResponseHead {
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

    private fun forwardEntityBody(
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

    private fun forwardChunkedBody(stream: BufferedHttpStream, out: OutputStream) {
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

    private fun readLineWithCrlf(stream: BufferedHttpStream): ByteArray? {
        val out = ByteArrayOutputStream(64)
        while (out.size() < 8192) {
            val b = stream.readByte()
            if (b < 0) return null
            out.write(b)
            if (b == '\n'.code) return out.toByteArray()
        }
        return out.toByteArray()
    }

    private fun copyExactBytes(stream: BufferedHttpStream, out: OutputStream, count: Long) {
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

    private fun copyUntilEof(stream: BufferedHttpStream, out: OutputStream) {
        val buf = ByteArray(16384)
        while (true) {
            val n = stream.read(buf, 0, buf.size)
            if (n <= 0) break
            out.write(buf, 0, n)
            out.flush()
        }
    }
}
