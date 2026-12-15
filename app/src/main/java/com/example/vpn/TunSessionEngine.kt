package com.example.vpn

import android.net.ConnectivityManager
import android.net.VpnService
import android.os.Build
import android.os.ParcelFileDescriptor
import com.example.data.model.VpnStats
import com.example.data.repository.FirewallRepository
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
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.Selector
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

    // Owner lookups (a system IPC) and first-time app label lookups can take tens of milliseconds each. They run on
    // this small pool so one slow lookup never stalls every other connection on the selector thread.
    private val resolverPool = java.util.concurrent.Executors.newFixedThreadPool(RESOLVER_THREADS) { r ->
        Thread(r, "NetWall-FlowResolver").apply { isDaemon = true }
    }

    /** Packets of flows whose owner is being looked up, in arrival order (selector thread only). */
    private val heldFlows = HashMap<SessionKey, ArrayList<EngineCommand.HandlePacket>>()

    private val tcp = TcpRelay(
        repository = repository,
        networkDetector = networkDetector,
        protect = { vpnService.protect(it) },
        tun = tunWriter,
        dnsCache = ipToDomainCache,
        counters = counters,
        httpsProxy = ::ensureHttpsProxyStarted,
        resolveUid = { resolveUid(PacketParser.PROTO_TCP, it) },
        recordLog = ::recordLog
    )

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

    private val icmp = IcmpRelay(
        repository = repository,
        networkDetector = networkDetector,
        protect = { vpnService.protect(it) },
        tun = tunWriter,
        dnsCache = ipToDomainCache,
        counters = counters,
        log = ::recordLog
    )

    private sealed interface EngineCommand {
        data class HandlePacket(val packet: PacketParser.ParsedPacket, val rawData: ByteArray, val rawLen: Int) : EngineCommand
        /** A worker finished looking up the owner of a new flow; its held packets can now be handled without blocking. */
        data class FlowResolved(val key: SessionKey, val uid: Int) : EngineCommand
        data object ReevaluateAllSessions : EngineCommand
        data object ResumeReads : EngineCommand
        data object Stop : EngineCommand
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
                .map {
                    listOf(
                        it.defaultNewAppAction, it.defaultSystemAppAction, it.globalDomainMode,
                        it.allowedConnections, it.appAllowedConnections
                    )
                }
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
        resolverPool.shutdownNow()
        icmp.shutdown()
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
        val reassembler = Ipv4Reassembler()
        val reassembler6 = Ipv6Reassembler()
        while (running.get()) {
            val len = try {
                tunInput.read(readBuffer)
            } catch (_: Exception) {
                break
            }
            if (len < 0) break
            if (len == 0) continue

            // Fragments are put back together first; a whole datagram is a fresh array we already own.
            val whole = when {
                Ipv4Reassembler.isFragment(readBuffer, len) -> reassembler.offer(readBuffer, len) ?: continue
                Ipv6Reassembler.isFragment(readBuffer, len) -> reassembler6.offer(readBuffer, len) ?: continue
                else -> null
            }
            val parsed = if (whole != null) PacketParser.parse(whole, whole.size) else PacketParser.parse(readBuffer, len)
            if (parsed == null) {
                reportUnsupported(readBuffer, len)
                continue
            }
            // Copy exact packet bytes so readBuffer can be reused immediately
            val copy = whole ?: readBuffer.copyOf(len)
            commandQueue.offer(EngineCommand.HandlePacket(parsed, copy, copy.size))
            selectorRef.get()?.wakeup()
            // Backpressure: if the engine falls behind, slow the reader instead of growing memory without bound.
            // The kernel TUN queue then drops excess packets and TCP retransmits.
            if (pendingInboundPackets.incrementAndGet() > MAX_PENDING_INBOUND) {
                try { Thread.sleep(2) } catch (_: InterruptedException) { break }
            }
        }
    }

    private val lastUnsupportedLogMs = HashMap<Int, Long>() // reader thread only

    /** A packet the engine cannot relay still leaves a trace in the log (at most one line a second per protocol). */
    private fun reportUnsupported(data: ByteArray, length: Int) {
        val protocol = PacketParser.unsupportedProtocol(data, length)
        if (protocol < 0) return
        counters.blockedPackets.incrementAndGet()
        val now = android.os.SystemClock.elapsedRealtime()
        if (now - (lastUnsupportedLogMs[protocol] ?: -2000L) < 1000L) return
        lastUnsupportedLogMs[protocol] = now
        val destination = runCatching {
            val isV4 = (data[0].toInt() ushr 4) == 4
            java.net.InetAddress.getByAddress(if (isV4) data.copyOfRange(16, 20) else data.copyOfRange(24, 40)).hostAddress
        }.getOrNull().orEmpty()
        val pkg = repository.resolvePackageForUid(-1)
        recordLog(
            -1, pkg, repository.resolveLabelForUid(-1, pkg), destination, 0, PacketParser.protocolName(protocol), null,
            false, "פרוטוקול לא נתמך: אנדרואיד אינה מאפשרת להעביר אותו (נחסם)", networkDetector.getCurrentContext()
        )
    }

    private fun enqueueTunWrite(packetBytes: ByteArray) = tunWriter.enqueue(packetBytes)

    private fun runTunWriterLoop() = tunWriter.run()

    private fun runSelectorLoop(selector: Selector) {
        val readBuf = ByteBuffer.allocateDirect(65536)
        val loadMeter = LoadMeter()
        var busySince = System.nanoTime()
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
                            if (!holdForOwnerLookup(cmd)) dispatch(cmd, selector)
                        }
                        is EngineCommand.FlowResolved -> {
                            uidCache.put(cmd.key, cmd.uid)
                            heldFlows.remove(cmd.key)?.forEach { dispatch(it, selector) }
                        }
                        EngineCommand.ReevaluateAllSessions -> {
                            reevaluateSessions()
                        }
                        EngineCommand.ResumeReads -> {
                            tcp.resumeAllReads()
                        }
                        EngineCommand.Stop -> {
                            closeAllSessions()
                            return
                        }
                    }
                }

                // Wait until I/O or wakeup (5s max timeout for idle reaping when sessions exist)
                val selectTimeout = if (tcp.size == 0 && udp.size == 0) 0L else 5000L
                val selectStart = System.nanoTime()
                loadMeter.addBusy(selectStart - busySince)
                val readyCount = selector.select(selectTimeout)
                busySince = System.nanoTime()
                loadMeter.addIdle(busySince - selectStart)

                if (!running.get()) break

                if (readyCount > 0) {
                    val iter = selector.selectedKeys().iterator()
                    while (iter.hasNext()) {
                        val key = iter.next()
                        iter.remove()
                        if (!key.isValid) continue
                        val attachment = key.attachment()
                        when (attachment) {
                            is TcpSession -> tcp.onKey(key, attachment, readBuf)
                            is UdpRelay.Session -> udp.handleKey(key, attachment, readBuf)
                        }
                    }
                }

                val now = System.currentTimeMillis()
                if (now - lastReapMs >= 10_000L) {
                    lastReapMs = now
                    reapIdleSessions(now)
                }
                if (now - lastStatsPushMs >= 750L) {
                    lastStatsPushMs = now
                    val load = loadMeter.roll()
                    _stats.value = VpnStats(
                        isRunning = true,
                        isAlwaysOnDetected = isAlwaysOn,
                        activeTcpSessions = tcp.size,
                        activeUdpSessions = udp.size,
                        allowedPackets = counters.allowedPackets.get(),
                        blockedPackets = counters.blockedPackets.get(),
                        bytesForwarded = counters.bytesForwarded.get(),
                        engineLoadPercent = load.percent,
                        engineLoadPeakPercent = load.peakPercent
                    )
                }
            }
        } catch (e: Exception) {
            _stats.value = _stats.value.copy(lastError = e.message)
        } finally {
            closeAllSessions()
            runCatching { selector.close() }
        }
    }

    private fun dispatch(cmd: EngineCommand.HandlePacket, selector: Selector) {
        when (cmd.packet.protocol) {
            PacketParser.PROTO_TCP -> tcp.handleOutbound(cmd.packet, cmd.rawData, selector)
            PacketParser.PROTO_UDP -> udp.handleOutbound(cmd.packet, cmd.rawData, selector)
            PacketParser.PROTO_ICMP, PacketParser.PROTO_ICMPV6 -> icmp.handleEchoRequest(cmd.packet, cmd.rawData)
        }
    }

    /**
     * New flows (a TCP SYN, the first datagram of a UDP flow) need their owner app. When that is not cached, the
     * packet is held and the lookup runs on the worker pool; later packets of the same flow queue behind it, so order
     * is kept. Returns true when the packet was held.
     */
    private fun holdForOwnerLookup(cmd: EngineCommand.HandlePacket): Boolean {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return false
        val pkt = cmd.packet
        val isNewTcp = pkt.protocol == PacketParser.PROTO_TCP &&
            (pkt.tcpFlags and PacketParser.TCP_SYN) != 0 && (pkt.tcpFlags and PacketParser.TCP_ACK) == 0
        if (!isNewTcp && pkt.protocol != PacketParser.PROTO_UDP) return false
        val key = SessionKey(pkt.ipVersion, pkt.protocol, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort)

        heldFlows[key]?.let { it.add(cmd); return true }
        val known = if (pkt.protocol == PacketParser.PROTO_TCP) tcp.hasSession(key) else udp.hasSession(key)
        if (known || uidCache.peek(key) != null) return false

        heldFlows[key] = arrayListOf(cmd)
        try {
            resolverPool.execute {
                val uid = queryOwnerUid(pkt.protocol, pkt)
                // Warm the package/label caches too, so the selector thread finds them ready.
                runCatching {
                    val pkg = repository.resolvePackageForUid(uid)
                    repository.resolveLabelForUid(uid, pkg)
                }
                if (running.get()) {
                    commandQueue.offer(EngineCommand.FlowResolved(key, uid))
                    selectorRef.get()?.wakeup()
                }
            }
        } catch (_: java.util.concurrent.RejectedExecutionException) {
            heldFlows.remove(key)
            return false
        }
        return true
    }

    private fun reevaluateSessions() {
        val netCtx = networkDetector.getCurrentContext()
        tcp.reevaluate(netCtx)
        udp.reevaluate(netCtx)
    }

    private fun reapIdleSessions(now: Long) {
        tcp.reap(now)
        udp.reap(now)
    }

    private fun closeAllSessions() {
        tcp.closeAll()
        udp.closeAll()
    }

    // getConnectionOwnerUid is a binder call; results are cached briefly per 5-tuple.
    private fun resolveUid(protocol: Int, pkt: PacketParser.ParsedPacket): Int {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.Q) return -1
        val key = SessionKey(pkt.ipVersion, protocol, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort)
        return uidCache.getOrResolve(key) { queryOwnerUid(protocol, pkt) }
    }

    private fun queryOwnerUid(protocol: Int, pkt: PacketParser.ParsedPacket): Int = runCatching {
        connectivityManager.getConnectionOwnerUid(
            protocol,
            InetSocketAddress(pkt.srcAddress, pkt.srcPort),
            InetSocketAddress(pkt.dstAddress, pkt.dstPort)
        )
    }.getOrDefault(-1)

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
        const val MAX_PENDING_INBOUND = 4096
        const val RESOLVER_THREADS = 3
    }
}
