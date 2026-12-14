package com.example.vpn

/**
 * Tells how busy the engine's selector thread is: the share of wall-clock time spent working
 * (handling packets and sockets) instead of waiting in select(). Pure and single-threaded: the selector
 * thread feeds it and calls [roll] on its own schedule.
 *
 * A thread that stays near 100% is the bottleneck; one that stays low is not, and adding threads would
 * only add complexity.
 */
internal class LoadMeter(private val historyWindows: Int = 20) {

    data class Reading(val percent: Int, val peakPercent: Int)

    private var busyNanos = 0L
    private var idleNanos = 0L
    private val history = ArrayDeque<Int>()

    fun addBusy(nanos: Long) {
        if (nanos > 0) busyNanos += nanos
    }

    fun addIdle(nanos: Long) {
        if (nanos > 0) idleNanos += nanos
    }

    /** Closes the current window: its load, and the highest load among the last [historyWindows] windows. */
    fun roll(): Reading {
        val total = busyNanos + idleNanos
        val percent = if (total <= 0L) 0 else ((busyNanos * 100) / total).toInt().coerceIn(0, 100)
        busyNanos = 0L
        idleNanos = 0L
        history.addLast(percent)
        while (history.size > historyWindows) history.removeFirst()
        return Reading(percent, history.max())
    }
}
