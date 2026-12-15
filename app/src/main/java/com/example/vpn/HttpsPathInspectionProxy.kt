package com.example.vpn

import android.net.VpnService
import android.os.Build
import com.example.data.model.NetworkContext
import com.example.data.repository.FirewallRepository
import com.example.domain.FlowVerdict
import com.example.domain.RuleEvaluator
import com.example.vpn.Http1.BufferedHttpStream
import com.example.vpn.Http1.copyExactBytes
import com.example.vpn.Http1.copyUntilEof
import com.example.vpn.Http1.forwardChunkedBody
import com.example.vpn.Http1.forwardEntityBody
import com.example.vpn.Http1.parseHttpRequestHead
import com.example.vpn.Http1.parseHttpResponseHead
import com.example.vpn.Http1.readHeaderBlock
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

                var eval = repository.ruleEvaluator.evaluate(
                    packageName = target.packageName,
                    domain = reqParsed.host,
                    destinationPort = target.dstPort,
                    isTcpSynPhase = false,
                    networkContext = netCtxNow,
                    path = reqParsed.path
                )
                // The upstream is the SNI host. A different Host header must not be a way around a rule on
                // the host we are really talking to, so the SNI host has to pass as well.
                if (eval.verdict != FlowVerdict.BLOCK && !reqParsed.host.equals(target.sniHost, ignoreCase = true)) {
                    val sniEval = repository.ruleEvaluator.evaluate(
                        packageName = target.packageName,
                        domain = target.sniHost,
                        destinationPort = target.dstPort,
                        isTcpSynPhase = false,
                        networkContext = netCtxNow,
                        path = reqParsed.path
                    )
                    if (sniEval.verdict == FlowVerdict.BLOCK) eval = sniEval
                }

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
}
