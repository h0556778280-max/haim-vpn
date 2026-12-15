package com.example.vpn

import com.example.data.model.AppRuleAction
import com.example.data.model.NetworkContext
import com.example.data.repository.FirewallRepository
import com.example.domain.FlowVerdict
import java.io.ByteArrayOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.Socket
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel

internal enum class TcpState {
    CONNECTING,
    MITM_CONNECTING,
    ESTABLISHED,
    CLIENT_FIN,
    SERVER_FIN,
    CLOSING
}

internal class TcpSession(
    val key: SessionKey,
    val uid: Int,
    val packageName: String?,
    val appLabel: String,
    val dstIpStr: String,
    var domain: String?,
    var deferredSniCheck: Boolean,
    var channel: SocketChannel,
    var selectionKey: SelectionKey?,
    var state: TcpState,
    val ep: TcpClientEndpoint,
    val outboundQueue: ArrayDeque<ByteBuffer> = ArrayDeque(),
    var lastActivityMs: Long = System.currentTimeMillis()
) {
    var bytesSentFromServer: Long = 0L
    var sniBuffer: ByteArrayOutputStream? = null
    var isMitmSession: Boolean = false

    // Client -> upstream half-close is only applied once every queued byte reached the upstream.
    var outputShutdown: Boolean = false
}

/**
 * TCP side of the engine: a small state machine per client connection, NAT'd onto a protected upstream socket.
 * Content-stage decisions (TLS SNI / HTTP Host and path) happen on the first client bytes of inspected flows.
 * Runs only on the selector thread (no locking needed).
 */
internal class TcpRelay(
    private val repository: FirewallRepository,
    private val networkDetector: NetworkDetector,
    private val protect: (Socket) -> Boolean,
    private val tun: TunWriter,
    private val dnsCache: DnsCache,
    private val counters: EngineCounters,
    private val httpsProxy: () -> HttpsPathInspectionProxy,
    private val resolveUid: (PacketParser.ParsedPacket) -> Int,
    private val recordLog: (
        uid: Int, pkg: String?, label: String, dstIp: String, dstPort: Int, protocol: String,
        domain: String?, allowed: Boolean, reason: String, netCtx: NetworkContext
    ) -> Unit
) {
    private val sessions = HashMap<SessionKey, TcpSession>()

    val size: Int get() = sessions.size

    fun hasSession(key: SessionKey): Boolean = sessions.containsKey(key)

    /** Called after the TUN writer drained: sessions paused for backpressure may read again. */
    fun resumeAllReads() {
        for (session in sessions.values) resumeReadIfPossible(session)
    }

    /** Dispatches a ready selector key of a TCP session. */
    fun onKey(sk: SelectionKey, session: TcpSession, readBuf: ByteBuffer) = handleKey(sk, session, readBuf)

    /** Closes sessions whose verdict became BLOCK (or needs inspection they did not get) after a rule/network change. */
    fun reevaluate(netCtx: NetworkContext) {
        val doomed = sessions.values.filter { session ->
            val eval = repository.ruleEvaluator.evaluate(
                packageName = session.packageName,
                domain = session.domain,
                destinationPort = session.key.dstPort,
                isTcpSynPhase = false,
                networkContext = netCtx
            )
            eval.verdict == FlowVerdict.BLOCK ||
                (!session.isMitmSession && eval.verdict == FlowVerdict.INSPECT_HTTPS_PATH)
        }
        doomed.forEach { closeTcpSession(it, sendRst = true) }
    }

    fun reap(now: Long) {
        sessions.values.filter { session ->
            val timeout = when (session.state) {
                TcpState.CONNECTING, TcpState.MITM_CONNECTING -> 20_000L
                TcpState.CLIENT_FIN, TcpState.SERVER_FIN -> 25_000L
                else -> 120_000L
            }
            now - session.lastActivityMs > timeout
        }.forEach { closeTcpSession(it, sendRst = false) }
    }

    fun closeAll() {
        sessions.values.toList().forEach { closeTcpSession(it, sendRst = false) }
    }

    private fun shouldPauseRead(session: TcpSession): Boolean =
        tun.isBacklogged() || session.ep.isClientWindowFull()

    private fun pauseRead(session: TcpSession, sk: SelectionKey) {
        tun.markReadsPaused()
        sk.interestOps(sk.interestOps() and SelectionKey.OP_READ.inv())
    }

    /** Resumes upstream reads once the client window and the TUN write queue both have room. */
    private fun resumeReadIfPossible(session: TcpSession) {
        if (session.state != TcpState.ESTABLISHED && session.state != TcpState.CLIENT_FIN) return
        val sk = session.selectionKey ?: return
        if (!sk.isValid || (sk.interestOps() and SelectionKey.OP_READ) != 0) return
        if (shouldPauseRead(session)) return
        sk.interestOps(sk.interestOps() or SelectionKey.OP_READ)
    }

    /** Half-closes the upstream only after the client's FIN AND all queued data was flushed. */
    private fun maybeShutdownUpstreamOutput(session: TcpSession) {
        if (!session.ep.clientFinReceived || session.outputShutdown) return
        if (session.outboundQueue.isNotEmpty() || session.deferredSniCheck) return
        if (session.state == TcpState.CONNECTING || session.state == TcpState.MITM_CONNECTING) return
        session.outputShutdown = true
        runCatching { session.channel.shutdownOutput() }
    }


    fun handleOutbound(
        pkt: PacketParser.ParsedPacket,
        rawData: ByteArray,
        selector: Selector
    ) {
        val key = SessionKey(
            pkt.ipVersion, PacketParser.PROTO_TCP, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort
        )
        val session = sessions[key]
        val flags = pkt.tcpFlags

        if ((flags and PacketParser.TCP_RST) != 0) {
            session?.let { closeTcpSession(it, sendRst = false) }
            return
        }
        if (session == null) {
            openTcpFlow(pkt, key, selector)
            return
        }

        session.lastActivityMs = System.currentTimeMillis()
        // A duplicate SYN while connecting/established carries nothing new.
        if ((flags and PacketParser.TCP_SYN) != 0) return

        if ((flags and PacketParser.TCP_ACK) != 0) {
            // Tracks the real receive window (including 0) and moves the ACK pointer forward only
            // (modular compare), so stale/duplicate ACKs are ignored.
            session.ep.onClientAck(pkt.tcpAck, pkt.tcpWindow)
            // Re-enable OP_READ if the client window / TUN queue have room again
            resumeReadIfPossible(session)
        }

        if (pkt.payloadLength > 0 && !acceptClientPayload(session, pkt, rawData, selector)) return
        if ((flags and PacketParser.TCP_FIN) != 0) acceptClientFin(session, pkt)
    }

    /** First packet of a flow: decide on the SYN, then open the protected upstream socket. */
    private fun openTcpFlow(
        pkt: PacketParser.ParsedPacket,
        key: SessionKey,
        selector: Selector
    ) {
        val flags = pkt.tcpFlags
        if ((flags and PacketParser.TCP_SYN) == 0 || (flags and PacketParser.TCP_ACK) != 0) {
            // Unknown non-SYN TCP packet: reset cleanly
            sendTcpReset(pkt)
            return
        }
        if (sessions.size >= MAX_SESSIONS) {
            // Resource guard: refuse new connections instead of exhausting file descriptors.
            counters.blockedPackets.incrementAndGet()
            val capUid = resolveUid(pkt)
            val capPkg = repository.resolvePackageForUid(capUid)
            recordLog(
                capUid, capPkg, repository.resolveLabelForUid(capUid, capPkg), pkt.dstAddress.hostAddress.orEmpty(),
                pkt.dstPort, "TCP", null, false, "הגעה לתקרת חיבורי TCP ($MAX_SESSIONS)", networkDetector.getCurrentContext()
            )
            sendTcpReset(pkt)
            return
        }

        val uid = resolveUid(pkt)
        val pkg = repository.resolvePackageForUid(uid)
        val label = repository.resolveLabelForUid(uid, pkg)
        val dstIpStr = pkt.dstAddress.hostAddress ?: ""
        val cachedDomain = dnsCache[dstIpStr]
        val netCtx = networkDetector.getCurrentContext()

        val eval = repository.ruleEvaluator.evaluate(
            packageName = pkg,
            domain = cachedDomain,
            destinationPort = pkt.dstPort,
            isTcpSynPhase = true,
            networkContext = netCtx
        )

        // 80/443 are always inspected. Other ports are inspected only when the (DNS-learned) host has a path rule,
        // so server-first protocols and unrelated traffic are never delayed or decrypted.
        val filtered = eval.effectiveAppAction == AppRuleAction.DOMAIN_FILTER
        val inspectContent = filtered && (
            pkt.dstPort == 443 || pkt.dstPort == 80 ||
                repository.ruleEvaluator.hostHasPathRule(pkg, cachedDomain, netCtx)
            )

        // A BLOCK on an inspected flow is deferred to the content stage, where the real host is known.
        if (eval.verdict == FlowVerdict.BLOCK && !inspectContent) {
            counters.blockedPackets.incrementAndGet()
            sendTcpReset(pkt)
            recordLog(uid, pkg, label, dstIpStr, pkt.dstPort, "TCP", cachedDomain, false, eval.reason, netCtx)
            return
        }
        val deferDecision = eval.verdict == FlowVerdict.DEFER_FOR_SNI || inspectContent

        val channel = openProtectedChannel(pkt) ?: run {
            sendTcpReset(pkt)
            return
        }

        val session = TcpSession(
            key = key,
            uid = uid,
            packageName = pkg,
            appLabel = label,
            dstIpStr = dstIpStr,
            domain = cachedDomain,
            deferredSniCheck = deferDecision,
            channel = channel,
            selectionKey = null,
            state = TcpState.CONNECTING,
            ep = TcpClientEndpoint(
                ipVersion = pkt.ipVersion,
                clientIp = pkt.srcIp,
                clientPort = pkt.srcPort,
                serverIp = pkt.dstIp,
                serverPort = pkt.dstPort,
                clientIsn = pkt.tcpSeq,
                serverIsn = System.nanoTime() and 0x7FFFFFFFL,
                initialClientWindow = pkt.tcpWindow.coerceAtLeast(16384),
                clientWindowScale = pkt.windowScale
            )
        )
        session.selectionKey = channel.register(selector, SelectionKey.OP_CONNECT, session)
        sessions[key] = session

        if (!deferDecision) {
            counters.allowedPackets.incrementAndGet()
            recordLog(uid, pkg, label, dstIpStr, pkt.dstPort, "TCP", cachedDomain, true, eval.reason, netCtx)
        }
    }

    /** Non-blocking upstream socket, protected so it does not route back into our own TUN. Null on failure. */
    private fun openProtectedChannel(pkt: PacketParser.ParsedPacket): SocketChannel? {
        var opened: SocketChannel? = null
        return try {
            SocketChannel.open().also { opened = it }.apply {
                configureBlocking(false)
                socket().tcpNoDelay = true
                if (!protect(socket())) throw java.io.IOException("protect() failed")
                connect(InetSocketAddress(pkt.dstAddress, pkt.dstPort))
            }
        } catch (_: Exception) {
            runCatching { opened?.close() }
            null
        }
    }

    /**
     * Queues the client's payload for the upstream, runs the content-stage decision while one is pending and ACKs.
     * Returns false when the rest of the packet (a FIN) must not be processed any more.
     */
    private fun acceptClientPayload(
        session: TcpSession,
        pkt: PacketParser.ParsedPacket,
        rawData: ByteArray,
        selector: Selector
    ): Boolean {
        // Sequence check ignores retransmissions cleanly; re-ACK with the expected seq.
        if (!session.ep.acceptPayload(pkt.tcpSeq, pkt.payloadLength)) {
            sendTcpAck(session)
            return true
        }
        counters.bytesForwarded.addAndGet(pkt.payloadLength.toLong())
        session.outboundQueue.addLast(ByteBuffer.wrap(rawData, pkt.payloadOffset, pkt.payloadLength))

        if (session.deferredSniCheck) {
            val buffer = session.sniBuffer ?: ByteArrayOutputStream(2048).also { session.sniBuffer = it }
            val room = (PayloadSniffer.MAX_INSPECT_BYTES - buffer.size()).coerceAtLeast(0)
            if (room > 0) buffer.write(rawData, pkt.payloadOffset, minOf(pkt.payloadLength, room))

            val sniffed = FlowSniffer.inspect(pkt.dstPort, buffer.toByteArray())
            if (sniffed.needMoreBytes) {
                // ACK the fragment so the client sends the rest of the ClientHello / HTTP head, while the
                // queued bytes are held back from the upstream.
                sendTcpAck(session)
                return false
            }
            session.deferredSniCheck = false
            session.sniBuffer = null
            sniffed.host?.let { session.domain = it }
            if (!decideDeferredFlow(session, pkt, sniffed, selector)) return false
        } else {
            counters.allowedPackets.incrementAndGet()
        }

        val sk = session.selectionKey
        if (sk != null && sk.isValid && !session.deferredSniCheck &&
            session.state != TcpState.CONNECTING && session.state != TcpState.MITM_CONNECTING
        ) {
            sk.interestOps(sk.interestOps() or SelectionKey.OP_WRITE)
        }
        // Acknowledge received payload immediately to the TUN client
        sendTcpAck(session)
        return true
    }

    /** Content-stage verdict once the real host/path is known. Returns false when the session was closed or handed off. */
    private fun decideDeferredFlow(
        session: TcpSession,
        pkt: PacketParser.ParsedPacket,
        sniffed: FlowSniffer.Result,
        selector: Selector
    ): Boolean {
        val netCtx = networkDetector.getCurrentContext()
        val eval = repository.ruleEvaluator.evaluate(
            packageName = session.packageName,
            domain = session.domain,
            destinationPort = pkt.dstPort,
            isTcpSynPhase = false,
            networkContext = netCtx,
            path = sniffed.path,
            isTlsTraffic = sniffed.isTls
        )
        val target = FlowSniffer.logTarget(session.domain, sniffed.path)

        when {
            eval.verdict == FlowVerdict.BLOCK -> {
                counters.blockedPackets.incrementAndGet()
                recordLog(
                    session.uid, session.packageName, session.appLabel,
                    session.dstIpStr, pkt.dstPort, "TCP", target, false, eval.reason, netCtx
                )
                closeTcpSession(session, sendRst = true)
                return false
            }
            eval.verdict == FlowVerdict.INSPECT_HTTPS_PATH && session.domain != null -> {
                val sniHost = session.domain!!
                if (!handOffToInspectionProxy(session, pkt, sniHost, netCtx, selector)) {
                    counters.blockedPackets.incrementAndGet()
                    recordLog(
                        session.uid, session.packageName, session.appLabel,
                        session.dstIpStr, pkt.dstPort, "HTTPS", sniHost,
                        false, "שגיאה בהפעלת בדיקת נתיב מוצפנת ($sniHost)", netCtx
                    )
                    closeTcpSession(session, sendRst = true)
                    return false
                }
                sendTcpAck(session)
                return false
            }
        }

        counters.allowedPackets.incrementAndGet()
        recordLog(
            session.uid, session.packageName, session.appLabel,
            session.dstIpStr, pkt.dstPort, "TCP", target, true, eval.reason, netCtx
        )
        return true
    }

    /**
     * Swaps the upstream leg of an established client connection for a loopback connection to the selective
     * HTTPS inspection proxy. Returns false (nothing changed) when the proxy could not be set up.
     */
    private fun handOffToInspectionProxy(
        session: TcpSession,
        pkt: PacketParser.ParsedPacket,
        sniHost: String,
        netCtx: com.example.data.model.NetworkContext,
        selector: Selector
    ): Boolean {
        var localPort = -1
        var proxyRef: HttpsPathInspectionProxy? = null
        return runCatching {
            val proxy = httpsProxy()
            proxyRef = proxy
            val loopChannel = SocketChannel.open().apply {
                configureBlocking(false)
                socket().tcpNoDelay = true
                bind(InetSocketAddress(InetAddress.getLoopbackAddress(), 0))
            }
            localPort = (loopChannel.localAddress as InetSocketAddress).port
            proxy.registerPendingTarget(
                clientLoopbackPort = localPort,
                target = HttpsPathInspectionProxy.MitmTarget(
                    uid = session.uid,
                    packageName = session.packageName,
                    appLabel = session.appLabel,
                    dstAddress = pkt.dstAddress,
                    dstIpStr = session.dstIpStr,
                    dstPort = pkt.dstPort,
                    sniHost = sniHost,
                    netCtx = netCtx
                )
            )
            loopChannel.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), proxy.proxyPort))

            session.selectionKey?.cancel()
            runCatching { session.channel.close() }
            session.channel = loopChannel
            session.isMitmSession = true
            session.state = TcpState.MITM_CONNECTING
            session.selectionKey = loopChannel.register(selector, SelectionKey.OP_CONNECT, session)
            true
        }.getOrElse {
            if (localPort > 0) proxyRef?.removePendingTarget(localPort)
            false
        }
    }

    private fun acceptClientFin(
        session: TcpSession,
        pkt: PacketParser.ParsedPacket
    ) {
        // The FIN occupies the sequence number right after this segment's payload (already accepted above).
        when (session.ep.onClientFin(pkt.tcpSeq, pkt.payloadLength)) {
            TcpClientEndpoint.FinResult.ACCEPTED -> {
                sendTcpAck(session)
                if (session.state == TcpState.SERVER_FIN) {
                    // Both directions are done. If upload data is still queued, handleTcpKey closes
                    // the session right after the queue is flushed.
                    if (session.outboundQueue.isEmpty()) closeTcpSession(session, sendRst = false)
                } else {
                    // Keep CONNECTING/MITM_CONNECTING states intact (finishConnect honours the flag).
                    if (session.state == TcpState.ESTABLISHED) session.state = TcpState.CLIENT_FIN
                    // Don't cut the upload short: shut down only after the queue is flushed.
                    maybeShutdownUpstreamOutput(session)
                }
            }
            TcpClientEndpoint.FinResult.DUPLICATE -> sendTcpAck(session)
            TcpClientEndpoint.FinResult.IGNORED -> Unit
        }
    }

    fun handleKey(
        sk: SelectionKey,
        session: TcpSession,
        readBuf: ByteBuffer
    ) {
        session.lastActivityMs = System.currentTimeMillis()
        try {
            if (sk.isConnectable) onUpstreamConnectable(sk, session)
            if (sk.isValid && sk.isWritable && !flushUpload(sk, session)) return
            if (sk.isValid && sk.isReadable) relayDownload(sk, session, readBuf)
        } catch (_: Exception) {
            closeTcpSession(session, sendRst = true)
        }
    }

    private fun onUpstreamConnectable(sk: SelectionKey, session: TcpSession) {
        if (!session.channel.finishConnect()) return
        // A MITM session already completed the client handshake (SYN-ACK sent earlier);
        // this connect is only the loopback leg to the inspection proxy.
        val loopbackLeg = session.isMitmSession
        session.state = if (session.ep.clientFinReceived) TcpState.CLIENT_FIN else TcpState.ESTABLISHED
        if (!loopbackLeg) tun.enqueue(session.ep.synAck())

        var ops = SelectionKey.OP_READ
        if (!session.deferredSniCheck && session.outboundQueue.isNotEmpty()) ops = ops or SelectionKey.OP_WRITE
        sk.interestOps(ops)
        maybeShutdownUpstreamOutput(session)
    }

    /** Writes queued client bytes upstream. Returns false when the session was closed. */
    private fun flushUpload(
        sk: SelectionKey,
        session: TcpSession
    ): Boolean {
        val queue = session.outboundQueue
        while (queue.isNotEmpty()) {
            val buf = queue.first()
            val written = session.channel.write(buf)
            if (written > 0) session.ep.onUpstreamWritten(written)
            if (buf.hasRemaining()) break
            queue.removeFirst()
            if (written == 0) break
        }
        if (queue.isEmpty()) {
            sk.interestOps(sk.interestOps() and SelectionKey.OP_WRITE.inv())
            // Upload fully flushed: now it is safe to half-close / finish the session.
            maybeShutdownUpstreamOutput(session)
            if (session.ep.clientFinReceived && session.state == TcpState.SERVER_FIN) {
                closeTcpSession(session, sendRst = false)
                return false
            }
        }
        // Re-open the client's send window once the backlog has drained.
        if (session.ep.needsWindowUpdate()) sendTcpAck(session)
        return true
    }

    private fun relayDownload(
        sk: SelectionKey,
        session: TcpSession,
        readBuf: ByteBuffer
    ) {
        if (shouldPauseRead(session)) {
            // Client window full or TUN queue backed up: stop reading upstream until an
            // ACK / window update (or the writer thread draining) resumes us.
            pauseRead(session, sk)
            return
        }
        // Read up to ~45 segments per wakeup (bounded by the client's free window) instead of one,
        // cutting selector wakeups and syscalls by an order of magnitude on downloads.
        val want = minOf(readBuf.capacity().toLong(), session.ep.sendRoom()).toInt().coerceAtLeast(1)
        readBuf.clear()
        readBuf.limit(want)
        val read = session.channel.read(readBuf)
        when {
            read == -1 -> {
                tun.enqueue(session.ep.fin())
                if (session.state == TcpState.CLIENT_FIN) {
                    closeTcpSession(session, sendRst = false)
                } else {
                    session.state = TcpState.SERVER_FIN
                    sk.interestOps(sk.interestOps() and SelectionKey.OP_READ.inv())
                }
            }
            read > 0 -> {
                readBuf.flip()
                val payload = PacketParser.copyFromBuffer(readBuf)
                counters.bytesForwarded.addAndGet(read.toLong())
                counters.allowedPackets.incrementAndGet()
                for (segment in session.ep.dataSegments(payload, 0, payload.size)) tun.enqueue(segment)
                session.bytesSentFromServer += read.toLong()
                // Flow control: stop reading when the client window is full or the TUN queue is large
                if (shouldPauseRead(session)) pauseRead(session, sk)
            }
        }
    }


    private fun sendTcpAck(session: TcpSession) {
        tun.enqueue(session.ep.ack())
    }

    private fun sendTcpReset(pkt: PacketParser.ParsedPacket) {
        tun.enqueue(TcpClientEndpoint.resetFor(pkt))
    }

    private fun closeTcpSession(
        session: TcpSession,
        sendRst: Boolean
    ) {
        if (sendRst) tun.enqueue(session.ep.rst())
        session.selectionKey?.cancel()
        runCatching { session.channel.close() }
        sessions.remove(session.key)
    }

    private companion object {
        // Each session holds a socket FD; cap them so a flood of connections cannot exhaust the process FD limit.
        const val MAX_SESSIONS = 512
    }
}
