package com.example.vpn

import com.example.data.db.ConnectionLogEntity
import com.example.data.model.LogGroupingMode
import com.example.data.model.NetworkContext
import com.example.data.preferences.FirewallSettings
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicInteger

/**
 * Buffers connection log entries produced on the packet path and hands them to a sink in batches.
 * Duplicate entries for the same app/target/verdict inside [dedupWindowMs] are dropped to keep the DB lean.
 */
internal class ConnectionLogger(
    private val settings: () -> FirewallSettings,
    private val clock: () -> Long = System::currentTimeMillis,
    private val dedupWindowMs: Long = 5_000L,
    private val maxBuffered: Int = 4_000
) {
    private val buffer = ConcurrentLinkedQueue<ConnectionLogEntity>()
    private val buffered = AtomicInteger(0)

    private val recent = object : LinkedHashMap<String, Long>(256, 0.75f, true) {
        override fun removeEldestEntry(eldest: MutableMap.MutableEntry<String, Long>?): Boolean = size > 512
    }

    fun record(
        uid: Int,
        packageName: String?,
        appLabel: String,
        dstIp: String,
        dstPort: Int,
        protocol: String,
        domain: String?,
        allowed: Boolean,
        reason: String,
        netCtx: NetworkContext
    ) {
        val current = settings()
        if (!current.loggingEnabled) return
        val now = clock()
        if (current.logGroupingMode != LogGroupingMode.NONE) {
            val dedupKey = "${packageName ?: uid}|${domain ?: dstIp}|$dstPort|$allowed"
            synchronized(recent) {
                val prev = recent[dedupKey]
                if (prev != null && now - prev < dedupWindowMs) return
                recent[dedupKey] = now
            }
        }
        // A flood (or a stalled database) must never grow memory without bound: drop the newest entries.
        if (buffered.get() >= maxBuffered) return
        buffered.incrementAndGet()
        buffer.offer(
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

    fun hasPending(): Boolean = buffer.isNotEmpty()

    /** Drains up to [maxEntries] buffered entries into [sink] in batches of [batchSize]. */
    suspend fun flush(
        maxEntries: Int = 1024,
        batchSize: Int = 128,
        sink: suspend (List<ConnectionLogEntity>) -> Unit
    ) {
        var drained = 0
        while (drained < maxEntries) {
            val batch = ArrayList<ConnectionLogEntity>(batchSize)
            while (batch.size < batchSize) {
                batch.add((buffer.poll() ?: break).also { buffered.decrementAndGet() })
            }
            if (batch.isEmpty()) return
            sink(batch)
            drained += batch.size
        }
    }
}
