package com.example.vpn

import android.os.ParcelFileDescriptor
import android.system.ErrnoException
import android.system.Os
import android.system.OsConstants
import android.system.StructTimeval
import com.example.data.model.NetworkContext
import com.example.data.repository.FirewallRepository
import com.example.domain.FlowVerdict
import java.io.FileDescriptor
import java.net.InetAddress
import java.util.concurrent.ArrayBlockingQueue
import java.util.concurrent.ThreadPoolExecutor
import java.util.concurrent.TimeUnit

/**
 * Relays ping (ICMP echo) through an unprivileged ICMP datagram socket, which Android allows without root.
 *
 * Android cannot tell which app sent a ping, so it is judged like any traffic that belongs to no known app
 * (the owner uid is unknown). Each ping is a short blocking exchange on a small worker pool, never on the
 * selector thread; when the pool is busy the ping is simply dropped (a lost ping is normal behaviour).
 */
internal class IcmpRelay(
    private val repository: FirewallRepository,
    private val networkDetector: NetworkDetector,
    private val protect: (Int) -> Boolean,
    private val tun: TunWriter,
    private val dnsCache: DnsCache,
    private val counters: EngineCounters,
    private val log: (
        uid: Int, pkg: String?, label: String, dstIp: String, dstPort: Int, protocol: String,
        domain: String?, allowed: Boolean, reason: String, netCtx: NetworkContext
    ) -> Unit
) {
    private val workers = ThreadPoolExecutor(
        0, WORKER_THREADS, 10, TimeUnit.SECONDS, ArrayBlockingQueue(QUEUE_SIZE),
        { r -> Thread(r, "NetWall-Ping").apply { isDaemon = true } },
        ThreadPoolExecutor.DiscardPolicy()
    )

    fun shutdown() {
        workers.shutdownNow()
    }

    /** Called on the selector thread: decides, logs, then hands the blocking exchange to a worker. */
    fun handleEchoRequest(pkt: PacketParser.ParsedPacket, raw: ByteArray) {
        val uid = UNKNOWN_UID
        val pkg = repository.resolvePackageForUid(uid)
        val label = repository.resolveLabelForUid(uid, pkg)
        val dstIp = pkt.dstAddress.hostAddress ?: return
        val netCtx = networkDetector.getCurrentContext()
        val domain = dnsCache[dstIp]

        val eval = repository.ruleEvaluator.evaluate(
            packageName = pkg,
            domain = domain,
            destinationPort = 0,
            isTcpSynPhase = false,
            networkContext = netCtx
        )
        if (eval.verdict == FlowVerdict.BLOCK) {
            counters.blockedPackets.incrementAndGet()
            log(uid, pkg, label, dstIp, 0, "ICMP", domain, false, eval.reason, netCtx)
            return
        }
        counters.allowedPackets.incrementAndGet()
        log(uid, pkg, label, dstIp, 0, "ICMP", domain, true, eval.reason, netCtx)
        workers.execute { exchange(pkt, raw) }
    }

    private fun exchange(pkt: PacketParser.ParsedPacket, raw: ByteArray) {
        val isV4 = pkt.ipVersion == 4
        var fd: FileDescriptor? = null
        try {
            fd = Os.socket(
                if (isV4) OsConstants.AF_INET else OsConstants.AF_INET6,
                OsConstants.SOCK_DGRAM,
                if (isV4) OsConstants.IPPROTO_ICMP else OsConstants.IPPROTO_ICMPV6
            )
            if (!protectSocket(fd)) return
            Os.setsockoptTimeval(fd, OsConstants.SOL_SOCKET, OsConstants.SO_RCVTIMEO, StructTimeval.fromMillis(TIMEOUT_MS))

            val message = IcmpEcho.requestMessage(pkt, raw)
            Os.sendto(fd, message, 0, message.size, 0, InetAddress.getByAddress(pkt.dstIp), 0)

            val buffer = ByteArray(MAX_REPLY)
            val received = Os.recvfrom(fd, buffer, 0, buffer.size, 0, null)
            val packet = IcmpEcho.replyPacket(pkt, raw, buffer, received) ?: return
            counters.bytesForwarded.addAndGet(received.toLong())
            tun.enqueue(packet)
        } catch (_: ErrnoException) {
            // timeout, unreachable or refused: the app just sees a lost ping
        } catch (_: Exception) {
        } finally {
            fd?.let { runCatching { Os.close(it) } }
        }
    }

    /** VpnService.protect needs an int fd; protecting a duplicate marks the same socket. */
    private fun protectSocket(fd: FileDescriptor): Boolean {
        val duplicate = ParcelFileDescriptor.dup(fd)
        return try {
            protect(duplicate.fd)
        } finally {
            runCatching { duplicate.close() }
        }
    }

    private companion object {
        const val UNKNOWN_UID = -1
        const val WORKER_THREADS = 4
        const val QUEUE_SIZE = 16
        const val TIMEOUT_MS = 3_000L
        const val MAX_REPLY = 2_048
    }
}
