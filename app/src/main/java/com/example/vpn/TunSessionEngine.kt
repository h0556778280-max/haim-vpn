package com.example.vpn

import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.example.data.db.ConnectionLogEntity
import com.example.data.model.AppRuleAction
import com.example.data.model.LogGroupingMode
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
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.Collections
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger
import java.util.concurrent.atomic.AtomicLong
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

    private val allowedPackets = AtomicLong(0L)
    private val blockedPackets = AtomicLong(0L)
    private val bytesForwarded = AtomicLong(0L)

    private val _stats = MutableStateFlow(VpnStats(isRunning = true, isAlwaysOnDetected = isAlwaysOn))
    val stats: StateFlow<VpnStats> = _stats.asStateFlow()

    private val commandQueue = ConcurrentLinkedQueue<EngineCommand>()
    private val tunWriteQueue = ConcurrentLinkedQueue<ByteArray>()

    // ConcurrentLinkedQueue.size() is O(n); keep explicit counters for the hot paths.
    private val tunWriteQueueSize = AtomicInteger(0)
    private val pendingInboundPackets = AtomicInteger(0)
    private val logBuffer = ConcurrentLinkedQueue<ConnectionLogEntity>()

    private val selectorRef = AtomicReference<Selector?>(null)
    private var readerThread: Thread? = null
    private var selectorThread: Thread? = null
    private var writerThread: Thread? = null

    private val tunInput = FileInputStream(tunFd.fileDescriptor)
    private val tunOutput = FileOutputStream(tunFd.fileDescriptor)

    // Bounded LRU IP -> domain cache populated by DNS responses
    private val ipToDomainCache: MutableMap<String, String> = Collections.synchronizedMap(
        object : LinkedHashMap<String, String>(512, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, String>?): Boolean {
                return size > 2048
            }
        }
    )

    // Deduplicate log entries within a 5s window to keep DB lean & battery friendly
    private val recentLogKeys: MutableMap<String, Long> = Collections.synchronizedMap(
        object : LinkedHashMap<String, Long>(256, 0.75f, true) {
            override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?): Boolean {
                return size > 512
            }
        }
    )

    private sealed interface EngineCommand {
        data class HandlePacket(val packet: PacketParser.ParsedPacket, val rawData: ByteArray, val rawLen: Int) : EngineCommand
        data object ReevaluateAllSessions : EngineCommand
        data object ResumeReads : EngineCommand
        data object Stop : EngineCommand
    }

    private data class SessionKey(
        val ipVersion: Int,
        val protocol: Int,
        val srcIp: ByteArray,
        val srcPort: Int,
        val dstIp: ByteArray,
        val dstPort: Int
    ) {
        private val cachedHash: Int = run {
            var h = ipVersion * 31 + protocol
            h = h * 31 + srcIp.contentHashCode()
            h = h * 31 + srcPort
            h = h * 31 + dstIp.contentHashCode()
            h = h * 31 + dstPort
            h
        }

        override fun equals(other: Any?): Boolean {
            if (this === other) return true
            if (other !is SessionKey) return false
            return ipVersion == other.ipVersion &&
                protocol == other.protocol &&
                srcPort == other.srcPort &&
                dstPort == other.dstPort &&
                srcIp.contentEquals(other.srcIp) &&
                dstIp.contentEquals(other.dstIp)
        }

        override fun hashCode(): Int = cachedHash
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
        var clientNextSeq: Long,
        var serverSeq: Long,
        var clientWindow: Int,
        val outboundQueue: ArrayDeque<ByteBuffer> = ArrayDeque(),
        var lastActivityMs: Long = System.currentTimeMillis()
    ) {
        var bytesSentFromServer: Long = 0L
        var lastAckedByClient: Long = serverSeq
        var sniBuffer: ByteArrayOutputStream? = null
        var isMitmSession: Boolean = false

        // Client -> upstream half-close is only applied once every queued byte reached the upstream.
        var clientFinPending: Boolean = false
        var outputShutdown: Boolean = false

        // Bytes ACKed to the client but not yet written upstream (drives the advertised window).
        var queuedBytes: Int = 0
        var windowClosedHint: Boolean = false
    }

    private class UdpSession(
        val key: SessionKey,
        val uid: Int,
        val packageName: String?,
        val appLabel: String,
        val dstIpStr: String,
        var domain: String?,
        val channel: DatagramChannel,
        var selectionKey: SelectionKey?,
        val isDns: Boolean,
        val outboundQueue: ArrayDeque<ByteBuffer> = ArrayDeque(),
        var lastActivityMs: Long = System.currentTimeMillis()
    )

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
        engineScope.launch {
            networkDetector.networkContext.drop(1).collect {
                if (running.get()) {
                    commandQueue.offer(EngineCommand.ReevaluateAllSessions)
                    selectorRef.get()?.wakeup()
                }
            }
        }
        engineScope.launch {
            repository.domainRulesFlow.drop(1).collect {
                if (running.get()) {
                    delay(120L)
                    commandQueue.offer(EngineCommand.ReevaluateAllSessions)
                    selectorRef.get()?.wakeup()
                }
            }
        }
        engineScope.launch {
            repository.appRulesFlow.drop(1).collect {
                if (running.get()) {
                    delay(120L)
                    commandQueue.offer(EngineCommand.ReevaluateAllSessions)
                    selectorRef.get()?.wakeup()
                }
            }
        }

        // Periodic log flush (every 2s; fewer wake-ups, and each flush drains the whole backlog)
        engineScope.launch {
            while (running.get()) {
                kotlinx.coroutines.delay(2000L)
                flushLogs()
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
                    if (allowed) allowedPackets.incrementAndGet() else blockedPackets.incrementAndGet()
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

    private val tunWriteSignal = Object()

    // Set when some TCP session stopped reading upstream because the TUN write queue was full.
    private val readsPausedForQueue = AtomicBoolean(false)

    private fun inFlightToClient(session: TcpSession): Long =
        (session.serverSeq - session.lastAckedByClient) and 0xFFFFFFFFL

    private fun shouldPauseRead(session: TcpSession): Boolean =
        tunWriteQueueSize.get() > 256 || inFlightToClient(session) >= session.clientWindow.toLong()

    private fun pauseRead(session: TcpSession, sk: SelectionKey) {
        if (tunWriteQueueSize.get() > 256) readsPausedForQueue.set(true)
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

    private fun advertisedWindow(session: TcpSession): Int =
        (MAX_RECV_WINDOW - session.queuedBytes).coerceIn(0, MAX_RECV_WINDOW)

    /** Half-closes the upstream only after the client's FIN AND all queued data was flushed. */
    private fun maybeShutdownUpstreamOutput(session: TcpSession) {
        if (!session.clientFinPending || session.outputShutdown) return
        if (session.outboundQueue.isNotEmpty() || session.deferredSniCheck) return
        if (session.state == TcpState.CONNECTING || session.state == TcpState.MITM_CONNECTING) return
        session.outputShutdown = true
        runCatching { session.channel.shutdownOutput() }
    }

    private fun enqueueTunWrite(packetBytes: ByteArray) {
        tunWriteQueue.offer(packetBytes)
        tunWriteQueueSize.incrementAndGet()
        synchronized(tunWriteSignal) {
            tunWriteSignal.notify()
        }
    }

    private fun runTunWriterLoop() {
        while (running.get() || tunWriteQueue.isNotEmpty()) {
            val pkt = tunWriteQueue.poll()
            if (pkt != null) {
                tunWriteQueueSize.decrementAndGet()
                try {
                    tunOutput.write(pkt)
                } catch (_: Exception) {
                    if (!running.get()) break
                }
                // Backlog drained enough: wake the selector so paused upstream reads can resume.
                if (tunWriteQueueSize.get() < 64 && readsPausedForQueue.compareAndSet(true, false)) {
                    commandQueue.offer(EngineCommand.ResumeReads)
                    selectorRef.get()?.wakeup()
                }
            } else {
                if (readsPausedForQueue.compareAndSet(true, false)) {
                    commandQueue.offer(EngineCommand.ResumeReads)
                    selectorRef.get()?.wakeup()
                }
                synchronized(tunWriteSignal) {
                    if (tunWriteQueue.isEmpty() && running.get()) {
                        // stop() interrupts this thread, so a long idle wait costs no latency
                        // and avoids waking the CPU twice a second while the network is idle.
                        runCatching { tunWriteSignal.wait(5_000L) }
                    }
                }
            }
        }
    }

    private fun runSelectorLoop(selector: Selector) {
        val tcpSessions = HashMap<SessionKey, TcpSession>()
        val udpSessions = HashMap<SessionKey, UdpSession>()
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
                                PacketParser.PROTO_UDP -> handleOutboundUdp(
                                    cmd.packet, cmd.rawData, selector, udpSessions
                                )
                            }
                        }
                        EngineCommand.ReevaluateAllSessions -> {
                            reevaluateSessions(tcpSessions, udpSessions)
                        }
                        EngineCommand.ResumeReads -> {
                            for (session in tcpSessions.values) resumeReadIfPossible(session)
                        }
                        EngineCommand.Stop -> {
                            closeAllSessions(tcpSessions, udpSessions)
                            return
                        }
                    }
                }

                // Wait until I/O or wakeup (5s max timeout for idle reaping when sessions exist)
                val selectTimeout = if (tcpSessions.isEmpty() && udpSessions.isEmpty()) 0L else 5000L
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
                            is UdpSession -> handleUdpKey(key, attachment, udpSessions, readBuf)
                        }
                    }
                }

                val now = System.currentTimeMillis()
                if (now - lastReapMs >= 10_000L) {
                    lastReapMs = now
                    reapIdleSessions(now, tcpSessions, udpSessions)
                }
                if (now - lastStatsPushMs >= 750L) {
                    lastStatsPushMs = now
                    _stats.value = VpnStats(
                        isRunning = true,
                        isAlwaysOnDetected = isAlwaysOn,
                        activeTcpSessions = tcpSessions.size,
                        activeUdpSessions = udpSessions.size,
                        allowedPackets = allowedPackets.get(),
                        blockedPackets = blockedPackets.get(),
                        bytesForwarded = bytesForwarded.get()
                    )
                }
            }
        } catch (e: Exception) {
            _stats.value = _stats.value.copy(lastError = e.message)
        } finally {
            closeAllSessions(tcpSessions, udpSessions)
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
        val existing = tcpSessions[key]
        val flags = pkt.tcpFlags

        if ((flags and PacketParser.TCP_RST) != 0) {
            existing?.let { closeTcpSession(it, tcpSessions, sendRst = false) }
            return
        }

        if (existing == null) {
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
            val isHttpOrTlsPort = pkt.dstPort == 443 || pkt.dstPort == 80 ||
                (eval.effectiveAppAction == AppRuleAction.DOMAIN_FILTER &&
                    repository.ruleEvaluator.hostHasPathRule(pkg, cachedDomain, netCtx))
            val deferForPortInspection = eval.effectiveAppAction == AppRuleAction.DOMAIN_FILTER && isHttpOrTlsPort

            if (eval.verdict == FlowVerdict.BLOCK && !deferForPortInspection) {
                blockedPackets.incrementAndGet()
                sendTcpReset(pkt)
                recordLog(uid, pkg, label, dstIpStr, pkt.dstPort, "TCP", cachedDomain, false, eval.reason, netCtx)
                return
            }

            // Always inspect actual TLS SNI / HTTP Host for DOMAIN_FILTER sessions on 80/443
            // so shared CDN IPs cannot spoof or bypass per-domain rules.
            val deferSni = eval.verdict == FlowVerdict.DEFER_FOR_SNI || deferForPortInspection
            var openedChannel: SocketChannel? = null
            val channel = try {
                SocketChannel.open().also { openedChannel = it }.apply {
                    configureBlocking(false)
                    socket().tcpNoDelay = true
                    // An unprotected upstream socket would route back into our own TUN (loop).
                    if (!vpnService.protect(socket())) throw java.io.IOException("protect() failed")
                    connect(InetSocketAddress(pkt.dstAddress, pkt.dstPort))
                }
            } catch (_: Exception) {
                runCatching { openedChannel?.close() }
                sendTcpReset(pkt)
                return
            }

            val serverInitialSeq = (System.nanoTime() and 0x7FFFFFFFL)
            val session = TcpSession(
                key = key,
                uid = uid,
                packageName = pkg,
                appLabel = label,
                dstIpStr = dstIpStr,
                domain = cachedDomain,
                deferredSniCheck = deferSni,
                channel = channel,
                selectionKey = null,
                state = TcpState.CONNECTING,
                clientNextSeq = (pkt.tcpSeq + 1L) and 0xFFFFFFFFL,
                serverSeq = serverInitialSeq,
                clientWindow = pkt.tcpWindow.coerceAtLeast(16384)
            )
            session.selectionKey = channel.register(selector, SelectionKey.OP_CONNECT, session)
            tcpSessions[key] = session

            if (!deferSni) {
                allowedPackets.incrementAndGet()
                recordLog(uid, pkg, label, dstIpStr, pkt.dstPort, "TCP", cachedDomain, true, eval.reason, netCtx)
            }
            return
        }

        existing.lastActivityMs = System.currentTimeMillis()
        // Track the real receive window (including 0) so downstream data never overruns the client.
        existing.clientWindow = pkt.tcpWindow

        // Duplicate SYN while connecting/established: re-ACK if established
        if ((flags and PacketParser.TCP_SYN) != 0) {
            return
        }

        if ((flags and PacketParser.TCP_ACK) != 0) {
            // Only move the ACK pointer forward (modular compare) so stale/duplicate ACKs are ignored.
            val advance = (pkt.tcpAck - existing.lastAckedByClient) and 0xFFFFFFFFL
            if (advance in 1L..0x7FFFFFFFL) {
                existing.lastAckedByClient = pkt.tcpAck
            }
            // Re-enable OP_READ if the client window / TUN queue have room again
            resumeReadIfPossible(existing)
        }

        if (pkt.payloadLength > 0) {
            // Check sequence number to ignore retransmissions cleanly
            if (pkt.tcpSeq == existing.clientNextSeq) {
                existing.clientNextSeq = (existing.clientNextSeq + pkt.payloadLength) and 0xFFFFFFFFL
                bytesForwarded.addAndGet(pkt.payloadLength.toLong())

                val buf = ByteBuffer.wrap(rawData, pkt.payloadOffset, pkt.payloadLength)
                existing.outboundQueue.addLast(buf)
                existing.queuedBytes += pkt.payloadLength

                if (existing.deferredSniCheck) {
                    val inspectBuf = existing.sniBuffer ?: ByteArrayOutputStream(2048).also { existing.sniBuffer = it }
                    val remainingCap = (8192 - inspectBuf.size()).coerceAtLeast(0)
                    if (remainingCap > 0) {
                        inspectBuf.write(rawData, pkt.payloadOffset, minOf(pkt.payloadLength, remainingCap))
                    }
                    val accumulated = inspectBuf.toByteArray()

                    var extractedHost: String? = null
                    var extractedHttpPath: String? = null
                    var tlsDetected = false
                    when (pkt.dstPort) {
                        443 -> {
                            extractedHost = PacketParser.extractTlsSni(accumulated, 0, accumulated.size)
                            tlsDetected = extractedHost != null
                        }
                        80 -> {
                            val hp = PacketParser.extractHttpHostAndPath(accumulated, 0, accumulated.size)
                            extractedHost = hp?.first
                            extractedHttpPath = hp?.second
                        }
                        else -> {
                            val tls = PacketParser.extractTlsSni(accumulated, 0, accumulated.size)
                            if (tls != null) {
                                extractedHost = tls
                                tlsDetected = true
                            } else {
                                val hp = PacketParser.extractHttpHostAndPath(accumulated, 0, accumulated.size)
                                extractedHost = hp?.first
                                extractedHttpPath = hp?.second
                            }
                        }
                    }

                    val needMoreBytes = extractedHost == null && isIncompleteTlsOrHttpHeader(accumulated)
                    if (needMoreBytes) {
                        // ACK current fragment so client sends remaining ClientHello/HTTP bytes,
                        // while holding outboundQueue from reaching the upstream server.
                        sendTcpAck(existing)
                        return
                    }

                    existing.deferredSniCheck = false
                    existing.sniBuffer = null
                    if (extractedHost == null) {
                        extractedHost = existing.domain
                    } else {
                        existing.domain = extractedHost
                    }

                    val netCtx = networkDetector.getCurrentContext()
                    val eval = repository.ruleEvaluator.evaluate(
                        packageName = existing.packageName,
                        domain = existing.domain,
                        destinationPort = pkt.dstPort,
                        isTcpSynPhase = false,
                        networkContext = netCtx,
                        path = extractedHttpPath,
                        isTlsTraffic = tlsDetected
                    )
                    if (eval.verdict == FlowVerdict.BLOCK) {
                        blockedPackets.incrementAndGet()
                        val logTarget = if (extractedHttpPath != null && existing.domain != null) {
                            "${existing.domain}${RuleEvaluator.normalizeRequestPath(extractedHttpPath)}"
                        } else {
                            existing.domain
                        }
                        recordLog(
                            existing.uid, existing.packageName, existing.appLabel,
                            existing.dstIpStr, pkt.dstPort, "TCP", logTarget,
                            false, eval.reason, netCtx
                        )
                        closeTcpSession(existing, tcpSessions, sendRst = true)
                        return
                    }

                    if (eval.verdict == FlowVerdict.INSPECT_HTTPS_PATH && existing.domain != null) {
                        val sniHost = existing.domain!!
                        var localPort = -1
                        var proxyRef: HttpsPathInspectionProxy? = null
                        val handedOff = runCatching {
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
                                    uid = existing.uid,
                                    packageName = existing.packageName,
                                    appLabel = existing.appLabel,
                                    dstAddress = pkt.dstAddress,
                                    dstIpStr = existing.dstIpStr,
                                    dstPort = pkt.dstPort,
                                    sniHost = sniHost,
                                    netCtx = netCtx
                                )
                            )
                            loopChannel.connect(InetSocketAddress(InetAddress.getLoopbackAddress(), proxy.proxyPort))

                            existing.selectionKey?.cancel()
                            runCatching { existing.channel.close() }
                            existing.channel = loopChannel
                            existing.isMitmSession = true
                            existing.state = TcpState.MITM_CONNECTING
                            existing.selectionKey = loopChannel.register(selector, SelectionKey.OP_CONNECT, existing)
                            true
                        }.getOrElse {
                            if (localPort > 0) proxyRef?.removePendingTarget(localPort)
                            false
                        }

                        if (!handedOff) {
                            blockedPackets.incrementAndGet()
                            recordLog(
                                existing.uid, existing.packageName, existing.appLabel,
                                existing.dstIpStr, pkt.dstPort, "HTTPS", sniHost,
                                false, "שגיאה בהפעלת בדיקת נתיב מוצפנת ($sniHost)", netCtx
                            )
                            closeTcpSession(existing, tcpSessions, sendRst = true)
                            return
                        }

                        sendTcpAck(existing)
                        return
                    }

                    allowedPackets.incrementAndGet()
                    val allowLogTarget = if (extractedHttpPath != null && existing.domain != null) {
                        "${existing.domain}${RuleEvaluator.normalizeRequestPath(extractedHttpPath)}"
                    } else {
                        existing.domain
                    }
                    recordLog(
                        existing.uid, existing.packageName, existing.appLabel,
                        existing.dstIpStr, pkt.dstPort, "TCP", allowLogTarget,
                        true, eval.reason, netCtx
                    )
                } else {
                    allowedPackets.incrementAndGet()
                }

                val sk = existing.selectionKey
                if (sk != null && sk.isValid && !existing.deferredSniCheck &&
                    existing.state != TcpState.CONNECTING && existing.state != TcpState.MITM_CONNECTING
                ) {
                    sk.interestOps(sk.interestOps() or SelectionKey.OP_WRITE)
                }

                // Acknowledge received payload immediately to TUN client
                sendTcpAck(existing)
            } else {
                // Out-of-order / retransmission: re-send ACK with expected seq
                sendTcpAck(existing)
            }
        }

        if ((flags and PacketParser.TCP_FIN) != 0) {
            // The FIN occupies the sequence number right after this segment's payload. Payload was
            // already accounted for above, so an in-order FIN (with or without data) lines up with
            // clientNextSeq; an already-processed (retransmitted) FIN does not and is only re-ACKed.
            val finSeq = (pkt.tcpSeq + pkt.payloadLength) and 0xFFFFFFFFL
            if (finSeq == existing.clientNextSeq && !existing.clientFinPending) {
                existing.clientNextSeq = (existing.clientNextSeq + 1L) and 0xFFFFFFFFL
                existing.clientFinPending = true
                sendTcpAck(existing)
                if (existing.state == TcpState.SERVER_FIN) {
                    // Both directions are done. If upload data is still queued, handleTcpKey closes
                    // the session right after the queue is flushed.
                    if (existing.outboundQueue.isEmpty()) {
                        closeTcpSession(existing, tcpSessions, sendRst = false)
                    }
                } else {
                    // Keep CONNECTING/MITM_CONNECTING states intact (finishConnect honours the flag).
                    if (existing.state == TcpState.ESTABLISHED) existing.state = TcpState.CLIENT_FIN
                    // Don't cut the upload short: shut down only after the queue is flushed.
                    maybeShutdownUpstreamOutput(existing)
                }
            } else if (existing.clientFinPending) {
                sendTcpAck(existing)
            }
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
                    session.state = if (session.clientFinPending) TcpState.CLIENT_FIN else TcpState.ESTABLISHED
                    if (!wasMitmConnecting) {
                        // Send SYN+ACK to client for newly connected direct upstream sessions
                        val synAck = PacketParser.buildTcpPacket(
                            ipVersion = session.key.ipVersion,
                            srcIp = session.key.dstIp,
                            dstIp = session.key.srcIp,
                            srcPort = session.key.dstPort,
                            dstPort = session.key.srcPort,
                            seq = session.serverSeq,
                            ack = session.clientNextSeq,
                            flags = PacketParser.TCP_SYN or PacketParser.TCP_ACK,
                            window = 65535,
                            mssOption = if (session.key.ipVersion == 4) 1440 else 1420
                        )
                        session.serverSeq = (session.serverSeq + 1L) and 0xFFFFFFFFL
                        session.lastAckedByClient = session.serverSeq
                        enqueueTunWrite(synAck)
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
                    if (written > 0) {
                        session.queuedBytes = (session.queuedBytes - written).coerceAtLeast(0)
                    }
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
                    if (session.clientFinPending && session.state == TcpState.SERVER_FIN) {
                        closeTcpSession(session, tcpSessions, sendRst = false)
                        return
                    }
                }
                // Re-open the client's send window once the backlog has drained.
                if (session.windowClosedHint && advertisedWindow(session) >= MAX_RECV_WINDOW / 2) {
                    session.windowClosedHint = false
                    sendTcpAck(session)
                }
            }

            if (sk.isValid && sk.isReadable) {
                if (shouldPauseRead(session)) {
                    // Client window full or TUN queue backed up: stop reading upstream until an
                    // ACK / window update (or the writer thread draining) resumes us.
                    pauseRead(session, sk)
                    return
                }
                val maxChunk = if (session.key.ipVersion == 4) 1440 else 1420
                // Read up to ~11 segments per wakeup (bounded by the client's free window) instead of one,
                // cutting selector wakeups and syscalls by an order of magnitude on downloads.
                val room = session.clientWindow.toLong() - inFlightToClient(session)
                val want = minOf(readBuf.capacity().toLong(), room).toInt().coerceAtLeast(1)
                readBuf.clear()
                readBuf.limit(want)
                val read = session.channel.read(readBuf)
                if (read == -1) {
                    // Server closed connection
                    val finPkt = PacketParser.buildTcpPacket(
                        ipVersion = session.key.ipVersion,
                        srcIp = session.key.dstIp,
                        dstIp = session.key.srcIp,
                        srcPort = session.key.dstPort,
                        dstPort = session.key.srcPort,
                        seq = session.serverSeq,
                        ack = session.clientNextSeq,
                        flags = PacketParser.TCP_FIN or PacketParser.TCP_ACK,
                        window = advertisedWindow(session)
                    )
                    session.serverSeq = (session.serverSeq + 1L) and 0xFFFFFFFFL
                    enqueueTunWrite(finPkt)

                    if (session.state == TcpState.CLIENT_FIN) {
                        closeTcpSession(session, tcpSessions, sendRst = false)
                    } else {
                        session.state = TcpState.SERVER_FIN
                        sk.interestOps(sk.interestOps() and SelectionKey.OP_READ.inv())
                    }
                } else if (read > 0) {
                    readBuf.flip()
                    val payload = PacketParser.copyFromBuffer(readBuf)
                    bytesForwarded.addAndGet(read.toLong())
                    allowedPackets.incrementAndGet()

                    var offset = 0
                    while (offset < payload.size) {
                        val segLen = minOf(maxChunk, payload.size - offset)
                        val dataPkt = PacketParser.buildTcpPacket(
                            ipVersion = session.key.ipVersion,
                            srcIp = session.key.dstIp,
                            dstIp = session.key.srcIp,
                            srcPort = session.key.dstPort,
                            dstPort = session.key.srcPort,
                            seq = session.serverSeq,
                            ack = session.clientNextSeq,
                            flags = PacketParser.TCP_PSH or PacketParser.TCP_ACK,
                            window = advertisedWindow(session),
                            payload = payload,
                            payloadOffset = offset,
                            payloadLength = segLen
                        )
                        session.serverSeq = (session.serverSeq + segLen.toLong()) and 0xFFFFFFFFL
                        enqueueTunWrite(dataPkt)
                        offset += segLen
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

    private fun handleOutboundUdp(
        pkt: PacketParser.ParsedPacket,
        rawData: ByteArray,
        selector: Selector,
        udpSessions: HashMap<SessionKey, UdpSession>
    ) {
        val isDns = pkt.dstPort == 53
        val key = SessionKey(
            pkt.ipVersion, PacketParser.PROTO_UDP, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort
        )
        val existing = udpSessions[key]
        if (existing == null && udpSessions.size >= MAX_UDP_SESSIONS) return

        val uid = existing?.uid ?: resolveUid(PacketParser.PROTO_UDP, pkt)
        val pkg = existing?.packageName ?: repository.resolvePackageForUid(uid)
        val label = existing?.appLabel ?: repository.resolveLabelForUid(uid, pkg)
        val dstIpStr = existing?.dstIpStr ?: (pkt.dstAddress.hostAddress ?: "")
        val netCtx = networkDetector.getCurrentContext()

        val domain = if (isDns) {
            PacketParser.extractDnsQueryDomain(rawData, pkt.payloadOffset, pkt.payloadLength)
        } else {
            existing?.domain ?: ipToDomainCache[dstIpStr]
        }

        // Established non-DNS flows were already vetted when the session was created, and rule
        // changes are handled by reevaluateSessions(): skip the (allocation-heavy) per-packet
        // evaluation for them. DNS queries are still evaluated every time.
        val eval = if (existing != null && !isDns) {
            null
        } else {
            repository.ruleEvaluator.evaluate(
                packageName = pkg,
                domain = domain,
                destinationPort = pkt.dstPort,
                isTcpSynPhase = false,
                networkContext = netCtx
            )
        }

        // For apps under DOMAIN_FILTER, block QUIC (UDP 443) so HTTP/3 cleanly falls back
        // to TLS over TCP 443 where exact SNI inspection can verify every domain without leaks.
        val blockQuicForDomainFilter = eval != null && !isDns && pkt.dstPort == 443 &&
            eval.effectiveAppAction == AppRuleAction.DOMAIN_FILTER

        if (eval != null && (eval.verdict == FlowVerdict.BLOCK || blockQuicForDomainFilter)) {
            blockedPackets.incrementAndGet()
            if (isDns) {
                val refusedPayload = PacketParser.buildDnsRefusedPayload(
                    rawData, pkt.payloadOffset, pkt.payloadLength, rcode = 5
                )
                if (refusedPayload != null) {
                    val dnsReply = PacketParser.buildUdpPacket(
                        ipVersion = pkt.ipVersion,
                        srcIp = pkt.dstIp,
                        dstIp = pkt.srcIp,
                        srcPort = pkt.dstPort,
                        dstPort = pkt.srcPort,
                        payload = refusedPayload
                    )
                    enqueueTunWrite(dnsReply)
                }
            }
            val reason = if (blockQuicForDomainFilter && eval.verdict != FlowVerdict.BLOCK) {
                "סינון כתובות: העברת QUIC (UDP 443) ל-TLS"
            } else {
                eval.reason
            }
            recordLog(
                uid, pkg, label, dstIpStr, pkt.dstPort,
                if (isDns) "DNS" else "UDP", domain, false, reason, netCtx
            )
            return
        }

        val session = existing ?: run {
            var openedChannel: DatagramChannel? = null
            val channel = try {
                DatagramChannel.open().also { openedChannel = it }.apply {
                    configureBlocking(false)
                    if (!vpnService.protect(socket())) throw java.io.IOException("protect() failed")
                    connect(InetSocketAddress(pkt.dstAddress, pkt.dstPort))
                }
            } catch (_: Exception) {
                runCatching { openedChannel?.close() }
                return
            }
            val newSession = UdpSession(
                key = key,
                uid = uid,
                packageName = pkg,
                appLabel = label,
                dstIpStr = dstIpStr,
                domain = domain,
                channel = channel,
                selectionKey = null,
                isDns = isDns
            )
            newSession.selectionKey = channel.register(selector, SelectionKey.OP_READ, newSession)
            udpSessions[key] = newSession
            recordLog(
                uid, pkg, label, dstIpStr, pkt.dstPort,
                if (isDns) "DNS" else "UDP", domain, true, eval?.reason.orEmpty(), netCtx
            )
            newSession
        }

        session.lastActivityMs = System.currentTimeMillis()
        if (domain != null) session.domain = domain

        if (pkt.payloadLength > 0) {
            allowedPackets.incrementAndGet()
            bytesForwarded.addAndGet(pkt.payloadLength.toLong())
            val buf = ByteBuffer.wrap(rawData, pkt.payloadOffset, pkt.payloadLength)
            session.outboundQueue.addLast(buf)
            val sk = session.selectionKey
            if (sk != null && sk.isValid) {
                sk.interestOps(sk.interestOps() or SelectionKey.OP_WRITE)
            }
        }
    }

    private fun handleUdpKey(
        sk: SelectionKey,
        session: UdpSession,
        udpSessions: HashMap<SessionKey, UdpSession>,
        readBuf: ByteBuffer
    ) {
        session.lastActivityMs = System.currentTimeMillis()
        try {
            if (sk.isWritable) {
                while (session.outboundQueue.isNotEmpty()) {
                    val buf = session.outboundQueue.first()
                    session.channel.write(buf)
                    if (buf.hasRemaining()) break
                    session.outboundQueue.removeFirst()
                }
                if (session.outboundQueue.isEmpty()) {
                    sk.interestOps(sk.interestOps() and SelectionKey.OP_WRITE.inv())
                }
            }

            if (sk.isValid && sk.isReadable) {
                readBuf.clear()
                val read = session.channel.read(readBuf)
                if (read > 0) {
                    readBuf.flip()
                    val payload = PacketParser.copyFromBuffer(readBuf)
                    bytesForwarded.addAndGet(read.toLong())
                    allowedPackets.incrementAndGet()

                    if (session.isDns) {
                        val mappings = PacketParser.extractDnsResponseMappings(payload, 0, payload.size)
                        for ((ip, host) in mappings) {
                            ipToDomainCache[ip] = host
                        }
                    }

                    val udpPkt = PacketParser.buildUdpPacket(
                        ipVersion = session.key.ipVersion,
                        srcIp = session.key.dstIp,
                        dstIp = session.key.srcIp,
                        srcPort = session.key.dstPort,
                        dstPort = session.key.srcPort,
                        payload = payload
                    )
                    enqueueTunWrite(udpPkt)
                }
            }
        } catch (_: Exception) {
            closeUdpSession(session, udpSessions)
        }
    }

    // getConnectionOwnerUid is a binder call. Cache by full 4-tuple (selector thread only) with a short TTL.
    private class UidCacheEntry(val uid: Int, val atMs: Long)
    private val uidCache = HashMap<SessionKey, UidCacheEntry>()

    private fun resolveUid(protocol: Int, pkt: PacketParser.ParsedPacket): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        val key = SessionKey(pkt.ipVersion, protocol, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort)
        val now = android.os.SystemClock.elapsedRealtime()
        uidCache[key]?.let { if (now - it.atMs < UID_CACHE_TTL_MS) return it.uid }
        val uid = runCatching {
            connectivityManager.getConnectionOwnerUid(
                protocol,
                InetSocketAddress(pkt.srcAddress, pkt.srcPort),
                InetSocketAddress(pkt.dstAddress, pkt.dstPort)
            )
        }.getOrDefault(-1)
        if (uid >= 0) { // never cache failures
            if (uidCache.size >= UID_CACHE_MAX) {
                uidCache.entries.removeAll { now - it.value.atMs >= UID_CACHE_TTL_MS }
                if (uidCache.size >= UID_CACHE_MAX) uidCache.clear()
            }
            uidCache[key] = UidCacheEntry(uid, now)
        }
        return uid
    }

    private fun sendTcpAck(session: TcpSession) {
        val window = advertisedWindow(session)
        if (window < MAX_RECV_WINDOW / 2) session.windowClosedHint = true
        val ackPkt = PacketParser.buildTcpPacket(
            ipVersion = session.key.ipVersion,
            srcIp = session.key.dstIp,
            dstIp = session.key.srcIp,
            srcPort = session.key.dstPort,
            dstPort = session.key.srcPort,
            seq = session.serverSeq,
            ack = session.clientNextSeq,
            flags = PacketParser.TCP_ACK,
            window = window
        )
        enqueueTunWrite(ackPkt)
    }

    private fun sendTcpReset(pkt: PacketParser.ParsedPacket) {
        val ackNum = if ((pkt.tcpFlags and PacketParser.TCP_SYN) != 0) {
            (pkt.tcpSeq + 1L) and 0xFFFFFFFFL
        } else {
            (pkt.tcpSeq + pkt.payloadLength) and 0xFFFFFFFFL
        }
        val rstPkt = PacketParser.buildTcpPacket(
            ipVersion = pkt.ipVersion,
            srcIp = pkt.dstIp,
            dstIp = pkt.srcIp,
            srcPort = pkt.dstPort,
            dstPort = pkt.srcPort,
            seq = if ((pkt.tcpFlags and PacketParser.TCP_ACK) != 0) pkt.tcpAck else 0L,
            ack = ackNum,
            flags = PacketParser.TCP_RST or PacketParser.TCP_ACK
        )
        enqueueTunWrite(rstPkt)
    }

    private fun closeTcpSession(
        session: TcpSession,
        tcpSessions: HashMap<SessionKey, TcpSession>,
        sendRst: Boolean
    ) {
        if (sendRst) {
            val rstPkt = PacketParser.buildTcpPacket(
                ipVersion = session.key.ipVersion,
                srcIp = session.key.dstIp,
                dstIp = session.key.srcIp,
                srcPort = session.key.dstPort,
                dstPort = session.key.srcPort,
                seq = session.serverSeq,
                ack = session.clientNextSeq,
                flags = PacketParser.TCP_RST or PacketParser.TCP_ACK
            )
            enqueueTunWrite(rstPkt)
        }
        session.selectionKey?.cancel()
        runCatching { session.channel.close() }
        tcpSessions.remove(session.key)
    }

    private fun closeUdpSession(
        session: UdpSession,
        udpSessions: HashMap<SessionKey, UdpSession>
    ) {
        session.selectionKey?.cancel()
        runCatching { session.channel.close() }
        udpSessions.remove(session.key)
    }

    private fun reevaluateSessions(
        tcpSessions: HashMap<SessionKey, TcpSession>,
        udpSessions: HashMap<SessionKey, UdpSession>
    ) {
        val netCtx = networkDetector.getCurrentContext()
        val tcpToClose = ArrayList<TcpSession>()
        for (session in tcpSessions.values) {
            val eval = repository.ruleEvaluator.evaluate(
                packageName = session.packageName,
                domain = session.domain,
                destinationPort = session.key.dstPort,
                isTcpSynPhase = false,
                networkContext = netCtx
            )
            if (eval.verdict == FlowVerdict.BLOCK ||
                (!session.isMitmSession && eval.verdict == FlowVerdict.INSPECT_HTTPS_PATH)
            ) {
                tcpToClose.add(session)
            }
        }
        tcpToClose.forEach { closeTcpSession(it, tcpSessions, sendRst = true) }

        val udpToClose = ArrayList<UdpSession>()
        for (session in udpSessions.values) {
            val eval = repository.ruleEvaluator.evaluate(
                packageName = session.packageName,
                domain = session.domain,
                destinationPort = session.key.dstPort,
                isTcpSynPhase = false,
                networkContext = netCtx
            )
            if (eval.verdict == FlowVerdict.BLOCK) {
                udpToClose.add(session)
            }
        }
        udpToClose.forEach { closeUdpSession(it, udpSessions) }
    }

    private fun reapIdleSessions(
        now: Long,
        tcpSessions: HashMap<SessionKey, TcpSession>,
        udpSessions: HashMap<SessionKey, UdpSession>
    ) {
        val expiredTcp = tcpSessions.values.filter { session ->
            val timeout = when (session.state) {
                TcpState.CONNECTING, TcpState.MITM_CONNECTING -> 20_000L
                TcpState.CLIENT_FIN, TcpState.SERVER_FIN -> 25_000L
                else -> 120_000L
            }
            now - session.lastActivityMs > timeout
        }
        expiredTcp.forEach { closeTcpSession(it, tcpSessions, sendRst = false) }

        val expiredUdp = udpSessions.values.filter { session ->
            val timeout = if (session.isDns) 15_000L else 60_000L
            now - session.lastActivityMs > timeout
        }
        expiredUdp.forEach { closeUdpSession(it, udpSessions) }
    }

    private fun closeAllSessions(
        tcpSessions: HashMap<SessionKey, TcpSession>,
        udpSessions: HashMap<SessionKey, UdpSession>
    ) {
        tcpSessions.values.toList().forEach { closeTcpSession(it, tcpSessions, sendRst = false) }
        udpSessions.values.toList().forEach { closeUdpSession(it, udpSessions) }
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
    ) {
        val settings = repository.ruleEvaluator.getCurrentSettings()
        if (!settings.loggingEnabled) return
        val now = System.currentTimeMillis()
        if (settings.logGroupingMode != LogGroupingMode.NONE) {
            val dedupKey = "${packageName ?: uid}|${domain ?: dstIp}|$dstPort|$allowed"
            val prev = recentLogKeys[dedupKey]
            if (prev != null && now - prev < 5_000L) return
            recentLogKeys[dedupKey] = now
        }

        logBuffer.offer(
            ConnectionLogEntity(
                timestamp = now,
                uid = uid,
                packageName = packageName ?: "uid:$uid",
                appLabel = appLabel,
                destinationIp = dstIp,
                destinationPort = dstPort,
                protocol = protocol,
                domain = domain,
                allowed = allowed,
                reason = reason,
                transport = netCtx.transport,
                provider = netCtx.provider
            )
        )
    }

    private suspend fun flushLogs() {
        // Drain the whole backlog (bounded per call) instead of 64 entries per tick, which let the
        // buffer grow without limit under heavy traffic.
        var drained = 0
        while (drained < 1024) {
            val batch = ArrayList<ConnectionLogEntity>(128)
            while (batch.size < 128) {
                val item = logBuffer.poll() ?: break
                batch.add(item)
            }
            if (batch.isEmpty()) return
            repository.insertLogs(batch)
            drained += batch.size
        }
    }

    private fun isIncompleteTlsOrHttpHeader(bytes: ByteArray): Boolean {
        if (bytes.size >= 8192) return false
        // Fragmented TLS ClientHello (e.g., Post-Quantum ML-KEM ClientHello > 1440 bytes)
        if (bytes.size >= 6 &&
            (bytes[0].toInt() and 0xFF) == 0x16 &&
            (bytes[1].toInt() and 0xFF) == 0x03 &&
            (bytes[5].toInt() and 0xFF) == 0x01
        ) {
            val recordLen = ((bytes[3].toInt() and 0xFF) shl 8) or (bytes[4].toInt() and 0xFF)
            return bytes.size < 5 + recordLen
        }
        // Fragmented HTTP request headers
        if (bytes.size < 2048) {
            val head = String(bytes, 0, minOf(bytes.size, 8), Charsets.US_ASCII)
            if (head.startsWith("GET ") || head.startsWith("POST ") ||
                head.startsWith("HEAD ") || head.startsWith("PUT ") ||
                head.startsWith("CONNECT ") || head.startsWith("OPTIONS ")
            ) {
                val text = String(bytes, Charsets.US_ASCII)
                return !text.contains("\r\n\r\n") && !text.contains("\n\n")
            }
        }
        return false
    }

    private companion object {
        // No TCP window scaling is negotiated with the local client, so 16 bits is the hard cap.
        const val MAX_RECV_WINDOW = 65535

        // Each session holds a socket FD; cap them so a flood of connections cannot exhaust the process FD limit.
        const val MAX_TCP_SESSIONS = 512
        const val MAX_UDP_SESSIONS = 192
        const val MAX_PENDING_INBOUND = 4096
        const val UID_CACHE_TTL_MS = 10_000L
        const val UID_CACHE_MAX = 256
    }
}
