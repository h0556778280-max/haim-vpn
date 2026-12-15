package com.example.vpn

import java.util.concurrent.atomic.AtomicLong

/** Traffic totals shown in the UI. Written from several engine threads, hence atomics. */
internal class EngineCounters {
    val allowedPackets = AtomicLong(0L)
    val blockedPackets = AtomicLong(0L)
    val bytesForwarded = AtomicLong(0L)
}
