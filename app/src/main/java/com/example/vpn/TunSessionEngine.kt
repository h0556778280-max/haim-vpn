package com.example.vpn

import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.example.data.model.AppRuleAction
import com.example.data.model.VpnStats
import com.example.data.repository.FirewallRepository
import com.example.domain.FlowVerdict
import com.example.domain.RuleEvaluator
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.drop
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.flow.distinctUntilChanged
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicReference

/**
 * NetGuard-inspired NIO Selector TUN packet forwarding engine.
 *
 * Design highlights:
 * - Zero polling: TUN read blocks in kernel; NIO Selector uses epoll with zero busy loops.
 * - Single Selector thread multiplexes all active TCP SocketChannels & UDP DatagramChannels.
 * - All user-app traffic traverses TUN (never excluded via addDisallowedApplication) so Android's
 *   "Block connections without VPN" works seamlessly while upstream sockets use VpnService.protect().
 */
class TunSessionEngine(
    private val vpnService: VpnService,
    private val tunFd: ParcelFileDescriptor,
    private val connectivityManager: ConnectivityManager,
    private val repository: FirewallRepository,
    private val networkDetector: NetworkDetector,
    private val localCaManager: LocalCaManager,
    private val isAlwaysOn: Boolean
) {
    private val running = AtomicBoolean(false)
    private val engineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    private val proxyLock = Any()
    @Volatile
    private var httpsPathProxy: HttpsPathInspectionProxy? = null

    private val counters = EngineCounters()

    private val _stats = MutableStateFlow(VpnStats(isRunning = true, isAlwaysOnDetected = isAlwaysOn))
    val stats: StateFlow<VpnStats> = _stats.asStateFlow()

    private val commandQueue = ConcurrentLinkedQueue<EngineCommand>()

    private val pendingInboundPackets = AtomicInteger(0)

    private val selectorRef = AtomicReference<Selector?>(null)
    private var readerThread: Thread? = null
    private var selectorThread: Thread? = null
    private var writerThread: Thread? = null

    private val tunInput = FileInputStream(tunFd.fileDescriptor)
    private val tunOutput = FileOutputStream(tunFd.fileDescriptor)
    private val tunWriter = TunWriter(
        output = tunOutput,
        isRunning = { running.get() },
        onDrained = {
            commandQueue.offer(EngineCommand.ResumeReads)
            selectorRef.get()?.wakeup()
        }
    )

    // Bounded LRU IP -> domain cache populated by DNS responses
    private val ipToDomainCache = DnsCache()

    private val connectionLogger = ConnectionLogger(settings = { repository.ruleEvaluator.getCurrentSettings() })
    private val uidCache = UidCache(clock = { android.os.SystemClock.elapsedRealtime() })

    private val udp = UdpRelay(
        repository = repository,
        networkDetector = networkDetector,
        protect = { vpnService.protect(it) },
        tun = tunWriter,
        dnsCache = ipToDomainCache,
        counters = counters,
        resolveUid = { resolveUid(PacketParser.PROTO_UDP, it) },
        log = ::recordLog
    )

    private sealed interface EngineCommand {
        data class HandlePacket(val packet: PacketParser.ParsedPacket, val rawData: ByteArray, val rawLen: Int) : EngineCommand
        data object ReevaluateAllSessions : EngineCommand
        data object ResumeReads : EngineCommand
        data object Stop : EngineCommand
    }

    private enum class TcpState {
        CONNECTING,
        MITM_CONNECTING,
        ESTABLISHED,
        CLIENT_FIN,
        SERVER_FIN,
        CLOSING
    }

    private class TcpSession(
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

    fun start() {
        if (!running.compareAndSet(false, true)) return

        val selector = Selector.open()
        selectorRef.set(selector)

        writerThread = Thread({ runTunWriterLoop() }, "NetWall-TunWriter").apply {
            priority = Thread.MAX_PRIORITY
            start()
        }
        selectorThread = Thread({ runSelectorLoop(selector) }, "NetWall-NioSelector").apply {
            priority = Thread.NORM_PRIORITY + 1
            start()
        }
        readerThread = Thread({ runTunReaderLoop() }, "NetWall-TunReader").apply {
            priority = Thread.MAX_PRIORITY
            start()
        }

        // Observe network context & rule changes to drop/re-route newly-restricted sessions immediately
        engineScope.launch {
            runCatching { ensureHttpsProxyStarted() }
        }
        // Re-route live sessions as soon as anything that can change a verdict changes.
        requestReevaluationOn(networkDetector.networkContext.drop(1), debounceMs = 0L)
        requestReevaluationOn(repository.domainRulesFlow.drop(1), debounceMs = 120L)
        requestReevaluationOn(repository.appRulesFlow.drop(1), debounceMs = 120L)
        requestReevaluationOn(
            repository.settingsFlow
                .map { Triple(it.defaultNewAppAction, it.defaultSystemAppAction, it.globalDomainMode) }
                .distinctUntilChanged()
                .drop(1),
            debounceMs = 120L
        )

        // Periodic log flush (every 2s; fewer wake-ups, and each flush drains the whole backlog)
        engineScope.launch {
            while (running.get()) {
                kotlinx.coroutines.delay(2000L)
                flushLogs()
            }
        }
    }

    private fun requestReevaluationOn(trigger: Flow<*>, debounceMs: Long) {
        engineScope.launch {
            trigger.collect {
                if (running.get()) {
                    if (debounceMs > 0L) delay(debounceMs)
                    commandQueue.offer(EngineCommand.ReevaluateAllSessions)
                    selectorRef.get()?.wakeup()
                }
            }
        }
    }

    private fun ensureHttpsProxyStarted(): HttpsPathInspectionProxy {
        httpsPathProxy?.let { if (it.proxyPort > 0) return it }
        synchronized(proxyLock) {
            httpsPathProxy?.let { if (it.proxyPort > 0) return it }
            val proxy = HttpsPathInspectionProxy(
                vpnService = vpnService,
                repository = repository,
                networkDetector = networkDetector,
                caManager = localCaManager,
                onDecisionLogged = { uid, pkg, label, dstIp, dstPort, domainOrUrl, allowed, reason, netCtx ->
                    if (allowed) counters.allowedPackets.incrementAndGet() else counters.blockedPackets.incrementAndGet()
                    recordLog(uid, pkg, label, dstIp, dstPort, "HTTPS", domainOrUrl, allowed, reason, netCtx)
                }
            )
            proxy.start()
            httpsPathProxy = proxy
            return proxy
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        commandQueue.offer(EngineCommand.Stop)
        selectorRef.get()?.wakeup()
        runCatching { httpsPathProxy?.stop() }
        httpsPathProxy = null
        runCatching { tunFd.close() }
        writerThread?.interrupt()
        readerThread?.interrupt()
        engineScope.cancel()
        // Flush the remaining log entries on a scope that survives engineScope's cancellation
        // (previously the flush was cancelled immediately and the last entries were lost).
        CoroutineScope(SupervisorJob() + Dispatchers.IO).launch { runCatching { flushLogs() } }
        _stats.value = _stats.value.copy(isRunning = false, activeTcpSessions = 0, activeUdpSessions = 0)
    }

    private fun runTunReaderLoop() {
        val readBuffer = ByteArray(32768)
        while (running.get()) {
            val len = try {
                tunInput.read(readBuffer)
            } catch (_: Exception) {
                break
            }
            if (len < 0) break
            if (len == 0) continue

            val parsed = PacketParser.parse(readBuffer, len) ?: continue
            // Copy exact packet bytes so readBuffer can be reused immediately
            val copy = readBuffer.copyOf(len)
            commandQueue.offer(EngineCommand.HandlePacket(parsed, copy, len))
            selectorRef.get()?.wakeup()
            // Backpressure: if the engine falls behind, slow the reader instead of growing memory without bound.
            // The kernel TUN queue then drops excess packets and TCP retransmits.
            if (pendingInboundPackets.incrementAndGet() > MAX_PENDING_INBOUND) {
                try { Thread.sleep(2) } catch (_: InterruptedException) { break }
            }
        }
    }

    private fun shouldPauseRead(session: TcpSession): Boolean =
        tunWriter.isBacklogged() || session.ep.isClientWindowFull()

    private fun pauseRead(session: TcpSession, sk: SelectionKey) {
        tunWriter.markReadsPaused()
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

    private fun enqueueTunWrite(packetBytes: ByteArray) = tunWriter.enqueue(packetBytes)

    private fun runTunWriterLoop() = tunWriter.run()

    private fun runSelectorLoop(selector: Selector) {
        val tcpSessions = HashMap<SessionKey, TcpSession>()
        val readBuf = ByteBuffer.allocateDirect(16384)
        var lastReapMs = System.currentTimeMillis()
        var lastStatsPushMs = 0L

        try {
            while (running.get()) {
                // Drain pending commands
                while (true) {
                    val cmd = commandQueue.poll() ?: break
                    when (cmd) {
                        is EngineCommand.HandlePacket -> {
                            pendingInboundPackets.decrementAndGet()
                            when (cmd.packet.protocol) {
                                PacketParser.PROTO_TCP -> handleOutboundTcp(
                                    cmd.packet, cmd.rawData, selector, tcpSessions
                                )
                                PacketParser.PROTO_UDP -> udp.handleOutbound(cmd.packet, cmd.rawData, selector)
                            }
                        }
                        EngineCommand.ReevaluateAllSessions -> {
                            reevaluateSessions(tcpSessions)
                        }
                        EngineCommand.ResumeReads -> {
                            for (session in tcpSessions.values) resumeReadIfPossible(session)
                        }
                        EngineCommand.Stop -> {
                            closeAllSessions(tcpSessions)
                            return
                        }
                    }
                }

                // Wait until I/O or wakeup (5s max timeout for idle reaping when sessions exist)
                val selectTimeout = if (tcpSessions.isEmpty() && udp.size == 0) 0L else 5000L
                val readyCount = selector.select(selectTimeout)

                if (!running.get()) break

                if (readyCount > 0) {
                    val iter = selector.selectedKeys().iterator()
                    while (iter.hasNext()) {
                        val key = iter.next()
                        iter.remove()
                        if (!key.isValid) continue
                        val attachment = key.attachment()
                        when (attachment) {
                            is TcpSession -> handleTcpKey(key, attachment, tcpSessions, readBuf)
                            is UdpRelay.Session -> udp.handleKey(key, attachment, readBuf)
                        }
                    }
                }

                val now = System.currentTimeMillis()
                if (now - lastReapMs >= 10_000L) {
                    lastReapMs = now
                    reapIdleSessions(now, tcpSessions)
                }
                if (now - lastStatsPushMs >= 750L) {
                    lastStatsPushMs = now
                    _stats.value = VpnStats(
                        isRunning = true,
                        isAlwaysOnDetected = isAlwaysOn,
                        activeTcpSessions = tcpSessions.size,
                        activeUdpSessions = udp.size,
                        allowedPackets = counters.allowedPackets.get(),
                        blockedPackets = counters.blockedPackets.get(),
                        bytesForwarded = counters.bytesForwarded.get()
                    )
                }
            }
        } catch (e: Exception) {
            _stats.value = _stats.value.copy(lastError = e.message)
        } finally {
            closeAllSessions(tcpSessions)
            runCatching { selector.close() }
        }
    }

    private fun handleOutboundTcp(
        pkt: PacketParser.ParsedPacket,
        rawData: ByteArray,
        selector: Selector,
        tcpSessions: HashMap<SessionKey, TcpSession>
    ) {
        val key = SessionKey(
            pkt.ipVersion, PacketParser.PROTO_TCP, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort
        )
        val session = tcpSessions[key]
        val flags = pkt.tcpFlags

        if ((flags and PacketParser.TCP_RST) != 0) {
            session?.let { closeTcpSession(it, tcpSessions, sendRst = false) }
            return
        }
        if (session == null) {
            openTcpFlow(pkt, key, selector, tcpSessions)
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

        if (pkt.payloadLength > 0 && !acceptClientPayload(session, pkt, rawData, selector, tcpSessions)) return
        if ((flags and PacketParser.TCP_FIN) != 0) acceptClientFin(session, pkt, tcpSessions)
    }

    /** First packet of a flow: decide on the SYN, then open the protected upstream socket. */
    private fun openTcpFlow(
        pkt: PacketParser.ParsedPacket,
        key: SessionKey,
        selector: Selector,
        tcpSessions: HashMap<SessionKey, TcpSession>
    ) {
        val flags = pkt.tcpFlags
        if ((flags and PacketParser.TCP_SYN) == 0 || (flags and PacketParser.TCP_ACK) != 0) {
            // Unknown non-SYN TCP packet: reset cleanly
            sendTcpReset(pkt)
            return
        }
        if (tcpSessions.size >= MAX_TCP_SESSIONS) {
            // Resource guard: refuse new connections instead of exhausting file descriptors.
            sendTcpReset(pkt)
            return
        }

        val uid = resolveUid(PacketParser.PROTO_TCP, pkt)
        val pkg = repository.resolvePackageForUid(uid)
        val label = repository.resolveLabelForUid(uid, pkg)
        val dstIpStr = pkt.dstAddress.hostAddress ?: ""
        val cachedDomain = ipToDomainCache[dstIpStr]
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
                initialClientWindow = pkt.tcpWindow.coerceAtLeast(16384)
            )
        )
        session.selectionKey = channel.register(selector, SelectionKey.OP_CONNECT, session)
        tcpSessions[key] = session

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
                if (!vpnService.protect(socket())) throw java.io.IOException("protect() failed")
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
        selector: Selector,
        tcpSessions: HashMap<SessionKey, TcpSession>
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
            if (!decideDeferredFlow(session, pkt, sniffed, selector, tcpSessions)) return false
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
        selector: Selector,
        tcpSessions: HashMap<SessionKey, TcpSession>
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
                closeTcpSession(session, tcpSessions, sendRst = true)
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
                    closeTcpSession(session, tcpSessions, sendRst = true)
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
            val proxy = ensureHttpsProxyStarted()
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
        pkt: PacketParser.ParsedPacket,
        tcpSessions: HashMap<SessionKey, TcpSession>
    ) {
        // The FIN occupies the sequence number right after this segment's payload (already accepted above).
        when (session.ep.onClientFin(pkt.tcpSeq, pkt.payloadLength)) {
            TcpClientEndpoint.FinResult.ACCEPTED -> {
                sendTcpAck(session)
                if (session.state == TcpState.SERVER_FIN) {
                    // Both directions are done. If upload data is still queued, handleTcpKey closes
                    // the session right after the queue is flushed.
                    if (session.outboundQueue.isEmpty()) closeTcpSession(session, tcpSessions, sendRst = false)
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

    private fun handleTcpKey(
        sk: SelectionKey,
        session: TcpSession,
        tcpSessions: HashMap<SessionKey, TcpSession>,
        readBuf: ByteBuffer
    ) {
        session.lastActivityMs = System.currentTimeMillis()
        try {
            if (sk.isConnectable) {
                if (session.channel.finishConnect()) {
                    // A MITM session already completed the client handshake (SYN-ACK sent earlier);
                    // this connect is only the loopback leg to the inspection proxy.
                    val wasMitmConnecting = session.isMitmSession
                    session.state = if (session.ep.clientFinReceived) TcpState.CLIENT_FIN else TcpState.ESTABLISHED
                    if (!wasMitmConnecting) {
                        // Send SYN+ACK to client for newly connected direct upstream sessions
                        enqueueTunWrite(session.ep.synAck())
                    }

                    var ops = SelectionKey.OP_READ
                    if (!session.deferredSniCheck && session.outboundQueue.isNotEmpty()) {
                        ops = ops or SelectionKey.OP_WRITE
                    }
                    sk.interestOps(ops)
                    maybeShutdownUpstreamOutput(session)
                }
            }

            if (sk.isValid && sk.isWritable) {
                while (session.outboundQueue.isNotEmpty()) {
                    val buf = session.outboundQueue.first()
                    val written = session.channel.write(buf)
                    if (written > 0) session.ep.onUpstreamWritten(written)
                    if (buf.hasRemaining()) {
                        break
                    }
                    session.outboundQueue.removeFirst()
                    if (written == 0) break
                }
                if (session.outboundQueue.isEmpty()) {
                    sk.interestOps(sk.interestOps() and SelectionKey.OP_WRITE.inv())
                    // Upload fully flushed: now it is safe to half-close / finish the session.
                    maybeShutdownUpstreamOutput(session)
                    if (session.ep.clientFinReceived && session.state == TcpState.SERVER_FIN) {
                        closeTcpSession(session, tcpSessions, sendRst = false)
                        return
                    }
                }
                // Re-open the client's send window once the backlog has drained.
                if (session.ep.needsWindowUpdate()) sendTcpAck(session)
            }

            if (sk.isValid && sk.isReadable) {
                if (shouldPauseRead(session)) {
                    // Client window full or TUN queue backed up: stop reading upstream until an
                    // ACK / window update (or the writer thread draining) resumes us.
                    pauseRead(session, sk)
                    return
                }
                // Read up to ~11 segments per wakeup (bounded by the client's free window) instead of one,
                // cutting selector wakeups and syscalls by an order of magnitude on downloads.
                val room = session.ep.sendRoom()
                val want = minOf(readBuf.capacity().toLong(), room).toInt().coerceAtLeast(1)
                readBuf.clear()
                readBuf.limit(want)
                val read = session.channel.read(readBuf)
                if (read == -1) {
                    // Server closed connection
                    enqueueTunWrite(session.ep.fin())

                    if (session.state == TcpState.CLIENT_FIN) {
                        closeTcpSession(session, tcpSessions, sendRst = false)
                    } else {
                        session.state = TcpState.SERVER_FIN
                        sk.interestOps(sk.interestOps() and SelectionKey.OP_READ.inv())
                    }
                } else if (read > 0) {
                    readBuf.flip()
                    val payload = PacketParser.copyFromBuffer(readBuf)
                    counters.bytesForwarded.addAndGet(read.toLong())
                    counters.allowedPackets.incrementAndGet()

                    for (segment in session.ep.dataSegments(payload, 0, payload.size)) {
                        enqueueTunWrite(segment)
                    }
                    session.bytesSentFromServer += read.toLong()

                    // Flow control: stop reading when the client window is full or TUN queue is large
                    if (shouldPauseRead(session)) {
                        pauseRead(session, sk)
                    }
                }
            }
        } catch (_: Exception) {
            closeTcpSession(session, tcpSessions, sendRst = true)
        }
    }

    // getConnectionOwnerUid is a binder call; results are cached briefly per 5-tuple.
    private fun resolveUid(protocol: Int, pkt: PacketParser.ParsedPacket): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        val key = SessionKey(pkt.ipVersion, protocol, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort)
        return uidCache.getOrResolve(key) {
            runCatching {
                connectivityManager.getConnectionOwnerUid(
                    protocol,
                    InetSocketAddress(pkt.srcAddress, pkt.srcPort),
                    InetSocketAddress(pkt.dstAddress, pkt.dstPort)
                )
            }.getOrDefault(-1)
        }
    }

    private fun sendTcpAck(session: TcpSession) {
        enqueueTunWrite(session.ep.ack())
    }

    private fun sendTcpReset(pkt: PacketParser.ParsedPacket) {
        enqueueTunWrite(TcpClientEndpoint.resetFor(pkt))
    }

    private fun closeTcpSession(
        session: TcpSession,
        tcpSessions: HashMap<SessionKey, TcpSession>,
        sendRst: Boolean
    ) {
        if (sendRst) enqueueTunWrite(session.ep.rst())
        session.selectionKey?.cancel()
        runCatching { session.channel.close() }
        tcpSessions.remove(session.key)
    }

    private fun reevaluateSessions(tcpSessions: HashMap<SessionKey, TcpSession>) {
        val netCtx = networkDetector.getCurrentContext()
        val doomed = tcpSessions.values.filter { session ->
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
        doomed.forEach { closeTcpSession(it, tcpSessions, sendRst = true) }
        udp.reevaluate(netCtx)
    }

    private fun reapIdleSessions(now: Long, tcpSessions: HashMap<SessionKey, TcpSession>) {
        tcpSessions.values.filter { session ->
            val timeout = when (session.state) {
                TcpState.CONNECTING, TcpState.MITM_CONNECTING -> 20_000L
                TcpState.CLIENT_FIN, TcpState.SERVER_FIN -> 25_000L
                else -> 120_000L
            }
            now - session.lastActivityMs > timeout
        }.forEach { closeTcpSession(it, tcpSessions, sendRst = false) }
        udp.reap(now)
    }

    private fun closeAllSessions(tcpSessions: HashMap<SessionKey, TcpSession>) {
        tcpSessions.values.toList().forEach { closeTcpSession(it, tcpSessions, sendRst = false) }
        udp.closeAll()
    }

    private fun recordLog(
        uid: Int,
        packageName: String?,
        appLabel: String,
        dstIp: String,
        dstPort: Int,
        protocol: String,
        domain: String?,
        allowed: Boolean,
        reason: String,
        netCtx: com.example.data.model.NetworkContext
    ) = connectionLogger.record(uid, packageName, appLabel, dstIp, dstPort, protocol, domain, allowed, reason, netCtx)

    private suspend fun flushLogs() = connectionLogger.flush { repository.insertLogs(it) }

    private companion object {
        // Each session holds a socket FD; cap them so a flood of connections cannot exhaust the process FD limit.
        const val MAX_TCP_SESSIONS = 512
        const val MAX_PENDING_INBOUND = 4096
    }
}
