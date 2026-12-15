package com.example.vpn

import com.example.data.model.AppRuleAction
import com.example.data.model.NetworkContext
import com.example.data.repository.FirewallRepository
import com.example.domain.FlowVerdict
import java.io.IOException
import java.net.DatagramSocket
import java.net.InetSocketAddress
import java.nio.ByteBuffer
import java.nio.channels.DatagramChannel
import java.nio.channels.SelectionKey
import java.nio.channels.Selector

/**
 * UDP side of the engine: one protected datagram socket per flow, DNS answers feed the IP -> host cache,
 * blocked DNS queries get a REFUSED reply. Runs only on the selector thread (no locking needed).
 */
internal class UdpRelay(
    private val repository: FirewallRepository,
    private val networkDetector: NetworkDetector,
    private val protect: (DatagramSocket) -> Boolean,
    private val tun: TunWriter,
    private val dnsCache: DnsCache,
    private val counters: EngineCounters,
    private val resolveUid: (PacketParser.ParsedPacket) -> Int,
    private val log: (
        uid: Int, pkg: String?, label: String, dstIp: String, dstPort: Int, protocol: String,
        domain: String?, allowed: Boolean, reason: String, netCtx: NetworkContext
    ) -> Unit
) {
    class Session(
        val key: SessionKey,
        val uid: Int,
        val packageName: String?,
        val appLabel: String,
        val dstIpStr: String,
        var domain: String?,
        val channel: DatagramChannel,
        val isDns: Boolean
    ) {
        var selectionKey: SelectionKey? = null
        val outboundQueue = ArrayDeque<ByteBuffer>()
        var lastActivityMs: Long = System.currentTimeMillis()
    }

    private val sessions = HashMap<SessionKey, Session>()

    val size: Int get() = sessions.size

    fun hasSession(key: SessionKey): Boolean = sessions.containsKey(key)

    fun handleOutbound(pkt: PacketParser.ParsedPacket, raw: ByteArray, selector: Selector) {
        val isDns = pkt.dstPort == DNS_PORT
        val key = SessionKey(pkt.ipVersion, PacketParser.PROTO_UDP, pkt.srcIp, pkt.srcPort, pkt.dstIp, pkt.dstPort)
        val existing = sessions[key]
        if (existing == null && sessions.size >= MAX_SESSIONS) {
            counters.blockedPackets.incrementAndGet()
            val capUid = resolveUid(pkt)
            val capPkg = repository.resolvePackageForUid(capUid)
            log(
                capUid, capPkg, repository.resolveLabelForUid(capUid, capPkg), pkt.dstAddress.hostAddress.orEmpty(),
                pkt.dstPort, "UDP", null, false, "הגעה לתקרת חיבורי UDP ($MAX_SESSIONS)", networkDetector.getCurrentContext()
            )
            return
        }

        val uid = existing?.uid ?: resolveUid(pkt)
        val pkg = existing?.packageName ?: repository.resolvePackageForUid(uid)
        val label = existing?.appLabel ?: repository.resolveLabelForUid(uid, pkg)
        val dstIp = existing?.dstIpStr ?: (pkt.dstAddress.hostAddress ?: "")
        val netCtx = networkDetector.getCurrentContext()
        val protocol = if (isDns) "DNS" else "UDP"

        val domain = if (isDns) {
            PacketParser.extractDnsQueryDomain(raw, pkt.payloadOffset, pkt.payloadLength)
        } else {
            existing?.domain ?: dnsCache[dstIp]
        }

        // Established non-DNS flows were vetted when the session was created and rule changes are handled by
        // reevaluate(): skip the per-packet evaluation. DNS queries are evaluated every time.
        val eval = if (existing != null && !isDns) null else repository.ruleEvaluator.evaluate(
            packageName = pkg,
            domain = domain,
            destinationPort = pkt.dstPort,
            isTcpSynPhase = false,
            networkContext = netCtx
        )

        // Under DOMAIN_FILTER, QUIC (UDP 443) is refused so HTTP/3 falls back to TLS over TCP 443,
        // where SNI inspection can verify every domain.
        val quicToTls = eval != null && !isDns && pkt.dstPort == 443 &&
            eval.effectiveAppAction == AppRuleAction.DOMAIN_FILTER

        if (eval != null && (eval.verdict == FlowVerdict.BLOCK || quicToTls)) {
            counters.blockedPackets.incrementAndGet()
            if (isDns) replyRefused(pkt, raw)
            val reason = if (quicToTls && eval.verdict != FlowVerdict.BLOCK) {
                "סינון כתובות: העברת QUIC (UDP 443) ל-TLS"
            } else {
                eval.reason
            }
            log(uid, pkg, label, dstIp, pkt.dstPort, protocol, domain, false, reason, netCtx)
            return
        }

        val session = existing ?: open(key, pkt, uid, pkg, label, dstIp, domain, isDns, selector) ?: return
        if (existing == null) {
            log(uid, pkg, label, dstIp, pkt.dstPort, protocol, domain, true, eval?.reason.orEmpty(), netCtx)
        }

        session.lastActivityMs = System.currentTimeMillis()
        if (domain != null) session.domain = domain

        if (pkt.payloadLength > 0) {
            if (session.outboundQueue.size >= MAX_QUEUED_DATAGRAMS) return // the sender is outpacing the socket: drop
            counters.allowedPackets.incrementAndGet()
            counters.bytesForwarded.addAndGet(pkt.payloadLength.toLong())
            session.outboundQueue.addLast(ByteBuffer.wrap(raw, pkt.payloadOffset, pkt.payloadLength))
            session.selectionKey?.takeIf { it.isValid }?.let { it.interestOps(it.interestOps() or SelectionKey.OP_WRITE) }
        }
    }

    private fun open(
        key: SessionKey, pkt: PacketParser.ParsedPacket, uid: Int, pkg: String?, label: String,
        dstIp: String, domain: String?, isDns: Boolean, selector: Selector
    ): Session? {
        var opened: DatagramChannel? = null
        val channel = try {
            DatagramChannel.open().also { opened = it }.apply {
                configureBlocking(false)
                if (!protect(socket())) throw IOException("protect() failed")
                connect(InetSocketAddress(pkt.dstAddress, pkt.dstPort))
            }
        } catch (_: Exception) {
            runCatching { opened?.close() }
            return null
        }
        val session = Session(key, uid, pkg, label, dstIp, domain, channel, isDns)
        session.selectionKey = channel.register(selector, SelectionKey.OP_READ, session)
        sessions[key] = session
        return session
    }

    private fun replyRefused(pkt: PacketParser.ParsedPacket, raw: ByteArray) {
        val refused = PacketParser.buildDnsRefusedPayload(raw, pkt.payloadOffset, pkt.payloadLength, rcode = 5) ?: return
        tun.enqueue(
            PacketParser.buildUdpPacket(
                ipVersion = pkt.ipVersion, srcIp = pkt.dstIp, dstIp = pkt.srcIp,
                srcPort = pkt.dstPort, dstPort = pkt.srcPort, payload = refused
            )
        )
    }

    fun handleKey(sk: SelectionKey, session: Session, readBuf: ByteBuffer) {
        session.lastActivityMs = System.currentTimeMillis()
        try {
            if (sk.isWritable) {
                while (session.outboundQueue.isNotEmpty()) {
                    val buf = session.outboundQueue.first()
                    session.channel.write(buf)
                    if (buf.hasRemaining()) break
                    session.outboundQueue.removeFirst()
                }
                if (session.outboundQueue.isEmpty()) sk.interestOps(sk.interestOps() and SelectionKey.OP_WRITE.inv())
            }
            if (sk.isValid && sk.isReadable) {
                readBuf.clear()
                val read = session.channel.read(readBuf)
                if (read > 0) {
                    readBuf.flip()
                    val payload = PacketParser.copyFromBuffer(readBuf)
                    counters.bytesForwarded.addAndGet(read.toLong())
                    counters.allowedPackets.incrementAndGet()
                    if (session.isDns) {
                        for ((ip, host) in PacketParser.extractDnsResponseMappings(payload, 0, payload.size)) {
                            dnsCache[ip] = host
                        }
                    }
                    tun.enqueue(
                        PacketParser.buildUdpPacket(
                            ipVersion = session.key.ipVersion, srcIp = session.key.dstIp, dstIp = session.key.srcIp,
                            srcPort = session.key.dstPort, dstPort = session.key.srcPort, payload = payload
                        )
                    )
                }
            }
        } catch (_: Exception) {
            close(session)
        }
    }

    /** Closes flows that a rule change now forbids (blocked, or QUIC of an app that moved to DOMAIN_FILTER). */
    fun reevaluate(netCtx: NetworkContext) {
        val doomed = sessions.values.filter { s ->
            val eval = repository.ruleEvaluator.evaluate(
                packageName = s.packageName,
                domain = s.domain,
                destinationPort = s.key.dstPort,
                isTcpSynPhase = false,
                networkContext = netCtx
            )
            eval.verdict == FlowVerdict.BLOCK ||
                (!s.isDns && s.key.dstPort == 443 && eval.effectiveAppAction == AppRuleAction.DOMAIN_FILTER)
        }
        doomed.forEach(::close)
    }

    fun reap(now: Long) {
        sessions.values
            .filter { now - it.lastActivityMs > (if (it.isDns) DNS_IDLE_MS else UDP_IDLE_MS) }
            .forEach(::close)
    }

    fun closeAll() {
        sessions.values.toList().forEach(::close)
    }

    private fun close(session: Session) {
        session.selectionKey?.cancel()
        runCatching { session.channel.close() }
        sessions.remove(session.key)
    }

    private companion object {
        const val DNS_PORT = 53
        // Each session holds a socket FD; cap them so a flood cannot exhaust the process FD limit.
        const val MAX_SESSIONS = 192
        const val MAX_QUEUED_DATAGRAMS = 256
        const val DNS_IDLE_MS = 15_000L
        const val UDP_IDLE_MS = 60_000L
    }
}
