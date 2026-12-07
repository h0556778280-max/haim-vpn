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
import java.io.ByteArrayOutputStream
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.io.FileInputStream
import java.io.FileOutputStream
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector
import java.nio.channels.SocketChannel
import java.util.Collections
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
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
    private val isAlwaysOn: Boolean
) {
    private val running = AtomicBoolean(false)
    private val engineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    private val allowedPackets = AtomicLong(0L)
    private val blockedPackets = AtomicLong(0L)
    private val bytesForwarded = AtomicLong(0L)

    private val _stats = MutableStateFlow(VpnStats(isRunning = true, isAlwaysOnDetected = isAlwaysOn))
    val stats: StateFlow<VpnStats> = _stats.asStateFlow()

    private val commandQueue = ConcurrentLinkedQueue<EngineCommand>()
    private val tunWriteQueue = ConcurrentLinkedQueue<ByteArray>()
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
        val channel: SocketChannel,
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

        // Observe network context changes to drop newly-blocked sessions immediately
        engineScope.launch {
            var first = true
            networkDetector.networkContext.collect {
                if (first) {
                    first = false
                } else if (running.get()) {
                    commandQueue.offer(EngineCommand.ReevaluateAllSessions)
                    selectorRef.get()?.wakeup()
                }
            }
        }

        // Periodic log flush (every 1s)
        engineScope.launch {
            while (running.get()) {
                kotlinx.coroutines.delay(1000L)
                flushLogs()
            }
        }
    }

    fun stop() {
        if (!running.compareAndSet(true, false)) return
        commandQueue.offer(EngineCommand.Stop)
        selectorRef.get()?.wakeup()
        runCatching { tunFd.close() }
        writerThread?.interrupt()
        readerThread?.interrupt()
        engineScope.launch { flushLogs() }
        engineScope.cancel()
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
        }
    }

    private val tunWriteSignal = Object()

    private fun enqueueTunWrite(packetBytes: ByteArray) {
        tunWriteQueue.offer(packetBytes)
        synchronized(tunWriteSignal) {
            tunWriteSignal.notify()
        }
    }

    private fun runTunWriterLoop() {
        while (running.get() || tunWriteQueue.isNotEmpty()) {
            val pkt = tunWriteQueue.poll()
            if (pkt != null) {
                try {
                    tunOutput.write(pkt)
                } catch (_: Exception) {
                    if (!running.get()) break
                }
            } else {
                synchronized(tunWriteSignal) {
                    if (tunWriteQueue.isEmpty() && running.get()) {
                        runCatching { tunWriteSignal.wait(500L) }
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

            val isHttpOrTlsPort = pkt.dstPort == 443 || pkt.dstPort == 80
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
            val channel = try {
                SocketChannel.open().apply {
                    configureBlocking(false)
                    socket().tcpNoDelay = true
                    vpnService.protect(socket())
                    connect(InetSocketAddress(pkt.dstAddress, pkt.dstPort))
                }
            } catch (_: Exception) {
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
        if (pkt.tcpWindow > 0) {
            existing.clientWindow = pkt.tcpWindow
        }

        // Duplicate SYN while connecting/established: re-ACK if established
        if ((flags and PacketParser.TCP_SYN) != 0) {
            return
        }

        if ((flags and PacketParser.TCP_ACK) != 0) {
            existing.lastAckedByClient = pkt.tcpAck
            // Re-enable OP_READ if window opened up
            if (existing.state == TcpState.ESTABLISHED) {
                val sk = existing.selectionKey
                if (sk != null && sk.isValid && (sk.interestOps() and SelectionKey.OP_READ) == 0) {
                    sk.interestOps(sk.interestOps() or SelectionKey.OP_READ)
                }
            }
        }

        if (pkt.payloadLength > 0) {
            // Check sequence number to ignore retransmissions cleanly
            if (pkt.tcpSeq == existing.clientNextSeq) {
                existing.clientNextSeq = (existing.clientNextSeq + pkt.payloadLength) and 0xFFFFFFFFL
                bytesForwarded.addAndGet(pkt.payloadLength.toLong())

                val buf = ByteBuffer.wrap(rawData, pkt.payloadOffset, pkt.payloadLength)
                existing.outboundQueue.addLast(buf)

                if (existing.deferredSniCheck) {
                    val inspectBuf = existing.sniBuffer ?: ByteArrayOutputStream(2048).also { existing.sniBuffer = it }
                    val remainingCap = (8192 - inspectBuf.size()).coerceAtLeast(0)
                    if (remainingCap > 0) {
                        inspectBuf.write(rawData, pkt.payloadOffset, minOf(pkt.payloadLength, remainingCap))
                    }
                    val accumulated = inspectBuf.toByteArray()

                    var extractedHost = when (pkt.dstPort) {
                        443 -> PacketParser.extractTlsSni(accumulated, 0, accumulated.size)
                        80 -> PacketParser.extractHttpHost(accumulated, 0, accumulated.size)
                        else -> PacketParser.extractTlsSni(accumulated, 0, accumulated.size)
                            ?: PacketParser.extractHttpHost(accumulated, 0, accumulated.size)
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
                        networkContext = netCtx
                    )
                    if (eval.verdict == FlowVerdict.BLOCK) {
                        blockedPackets.incrementAndGet()
                        recordLog(
                            existing.uid, existing.packageName, existing.appLabel,
                            existing.dstIpStr, pkt.dstPort, "TCP", existing.domain,
                            false, eval.reason, netCtx
                        )
                        closeTcpSession(existing, tcpSessions, sendRst = true)
                        return
                    }
                    allowedPackets.incrementAndGet()
                    recordLog(
                        existing.uid, existing.packageName, existing.appLabel,
                        existing.dstIpStr, pkt.dstPort, "TCP", existing.domain,
                        true, eval.reason, netCtx
                    )
                } else {
                    allowedPackets.incrementAndGet()
                }

                val sk = existing.selectionKey
                if (sk != null && sk.isValid && !existing.deferredSniCheck && existing.state != TcpState.CONNECTING) {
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
            if (pkt.tcpSeq == existing.clientNextSeq || pkt.payloadLength == 0) {
                existing.clientNextSeq = (existing.clientNextSeq + 1L) and 0xFFFFFFFFL
                sendTcpAck(existing)
                runCatching { existing.channel.shutdownOutput() }
                if (existing.state == TcpState.SERVER_FIN) {
                    closeTcpSession(existing, tcpSessions, sendRst = false)
                } else {
                    existing.state = TcpState.CLIENT_FIN
                }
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
                    session.state = TcpState.ESTABLISHED
                    // Send SYN+ACK to client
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

                    var ops = SelectionKey.OP_READ
                    if (!session.deferredSniCheck && session.outboundQueue.isNotEmpty()) {
                        ops = ops or SelectionKey.OP_WRITE
                    }
                    sk.interestOps(ops)
                }
            }

            if (sk.isValid && sk.isWritable) {
                while (session.outboundQueue.isNotEmpty()) {
                    val buf = session.outboundQueue.first()
                    val written = session.channel.write(buf)
                    if (buf.hasRemaining()) {
                        break
                    }
                    session.outboundQueue.removeFirst()
                    if (written == 0) break
                }
                if (session.outboundQueue.isEmpty()) {
                    sk.interestOps(sk.interestOps() and SelectionKey.OP_WRITE.inv())
                }
            }

            if (sk.isValid && sk.isReadable) {
                val maxChunk = if (session.key.ipVersion == 4) 1440 else 1420
                readBuf.clear()
                readBuf.limit(maxChunk)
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
                        flags = PacketParser.TCP_FIN or PacketParser.TCP_ACK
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

                    val dataPkt = PacketParser.buildTcpPacket(
                        ipVersion = session.key.ipVersion,
                        srcIp = session.key.dstIp,
                        dstIp = session.key.srcIp,
                        srcPort = session.key.dstPort,
                        dstPort = session.key.srcPort,
                        seq = session.serverSeq,
                        ack = session.clientNextSeq,
                        flags = PacketParser.TCP_PSH or PacketParser.TCP_ACK,
                        payload = payload,
                        payloadOffset = 0,
                        payloadLength = payload.size
                    )
                    session.serverSeq = (session.serverSeq + read.toLong()) and 0xFFFFFFFFL
                    session.bytesSentFromServer += read.toLong()
                    enqueueTunWrite(dataPkt)

                    // Simple flow control backpressure if TUN queue grows large
                    if (tunWriteQueue.size > 256) {
                        sk.interestOps(sk.interestOps() and SelectionKey.OP_READ.inv())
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

        val eval = repository.ruleEvaluator.evaluate(
            packageName = pkg,
            domain = domain,
            destinationPort = pkt.dstPort,
            isTcpSynPhase = false,
            networkContext = netCtx
        )

        // For apps under DOMAIN_FILTER, block QUIC (UDP 443) so HTTP/3 cleanly falls back
        // to TLS over TCP 443 where exact SNI inspection can verify every domain without leaks.
        val blockQuicForDomainFilter = !isDns && pkt.dstPort == 443 &&
            eval.effectiveAppAction == AppRuleAction.DOMAIN_FILTER

        if (eval.verdict == FlowVerdict.BLOCK || blockQuicForDomainFilter) {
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
            val channel = try {
                DatagramChannel.open().apply {
                    configureBlocking(false)
                    vpnService.protect(socket())
                    connect(InetSocketAddress(pkt.dstAddress, pkt.dstPort))
                }
            } catch (_: Exception) {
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
                if (isDns) "DNS" else "UDP", domain, true, eval.reason, netCtx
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

    private fun resolveUid(protocol: Int, pkt: PacketParser.ParsedPacket): Int {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            return runCatching {
                connectivityManager.getConnectionOwnerUid(
                    protocol,
                    InetSocketAddress(pkt.srcAddress, pkt.srcPort),
                    InetSocketAddress(pkt.dstAddress, pkt.dstPort)
                )
            }.getOrDefault(-1)
        }
        return -1
    }

    private fun sendTcpAck(session: TcpSession) {
        val ackPkt = PacketParser.buildTcpPacket(
            ipVersion = session.key.ipVersion,
            srcIp = session.key.dstIp,
            dstIp = session.key.srcIp,
            srcPort = session.key.dstPort,
            dstPort = session.key.srcPort,
            seq = session.serverSeq,
            ack = session.clientNextSeq,
            flags = PacketParser.TCP_ACK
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
            if (eval.verdict == FlowVerdict.BLOCK) {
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
                TcpState.CONNECTING -> 20_000L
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
        if (logBuffer.isEmpty()) return
        val batch = ArrayList<ConnectionLogEntity>(64)
        while (batch.size < 64) {
            val item = logBuffer.poll() ?: break
            batch.add(item)
        }
        if (batch.isNotEmpty()) {
            repository.insertLogs(batch)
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
}
