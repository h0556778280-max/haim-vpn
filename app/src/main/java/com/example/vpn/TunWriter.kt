package com.example.vpn

import java.io.OutputStream
import java.util.concurrent.ConcurrentLinkedQueue
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.atomic.AtomicInteger

/**
 * Single writer toward the TUN device. Packets are queued by the selector thread and written here,
 * so a slow TUN write never stalls socket handling.
 *
 * ConcurrentLinkedQueue.size() is O(n), hence the explicit counter.
 */
internal class TunWriter(
    private val output: OutputStream,
    private val isRunning: () -> Boolean,
    /** Called when upstream reads that were paused for lack of queue room may resume. */
    private val onDrained: () -> Unit
) {
    private val queue = ConcurrentLinkedQueue<ByteArray>()
    private val size = AtomicInteger(0)
    private val signal = Object()
    private val readsPaused = AtomicBoolean(false)

    fun backlog(): Int = size.get()

    fun isBacklogged(): Boolean = size.get() > HIGH_WATER

    /** Remember that some reader stopped because this queue was full. */
    fun markReadsPaused() {
        if (isBacklogged()) readsPaused.set(true)
    }

    fun enqueue(packet: ByteArray) {
        queue.offer(packet)
        size.incrementAndGet()
        synchronized(signal) { signal.notify() }
    }

    /** Blocking loop for the writer thread. Drains the queue even after stop to flush last packets. */
    fun run() {
        while (isRunning() || queue.isNotEmpty()) {
            val pkt = queue.poll()
            if (pkt != null) {
                size.decrementAndGet()
                try {
                    output.write(pkt)
                } catch (_: Exception) {
                    if (!isRunning()) break
                }
                if (size.get() < LOW_WATER) notifyIfPaused()
            } else {
                notifyIfPaused()
                synchronized(signal) {
                    // stop() interrupts this thread, so a long idle wait costs no latency
                    // and keeps the CPU asleep while the network is idle.
                    if (queue.isEmpty() && isRunning()) runCatching { signal.wait(IDLE_WAIT_MS) }
                }
            }
        }
    }

    private fun notifyIfPaused() {
        if (readsPaused.compareAndSet(true, false)) onDrained()
    }

    companion object {
        const val HIGH_WATER = 256
        const val LOW_WATER = 64
        private const val IDLE_WAIT_MS = 5_000L
    }
}
