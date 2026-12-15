package com.example.vpn

import com.example.data.model.FilterProvider

/**
 * Turns a series of probe rounds into a stable provider, so a single odd answer cannot flip the network
 * between "filtered" and "standard" (which would flip every rule scoped to NetFree / Etrog with it).
 *
 *  - An inconclusive round (nothing reachable) never changes the provider.
 *  - A positive round is adopted at once.
 *  - A filtered network is only downgraded to "standard" after [downgradeAfter] consecutive clean rounds.
 */
internal class ProviderTracker(private val downgradeAfter: Int = 2) {

    class Decision(val provider: FilterProvider, val summary: String)

    private var cleanStreak = 0

    /** True while a clean round was seen but not yet enough of them to give up the current positive result. */
    val pendingDowngrade: Boolean get() = cleanStreak > 0

    fun reset() {
        cleanStreak = 0
    }

    fun apply(current: FilterProvider, outcome: ProbeOutcome): Decision {
        val filtered = current == FilterProvider.NETFREE || current == FilterProvider.ETROG
        if (!outcome.conclusive) {
            val summary = if (filtered) "${outcome.summary} (נשמר הזיהוי הקודם)" else outcome.summary
            return Decision(if (filtered || current == FilterProvider.STANDARD) current else outcome.provider, summary)
        }
        if (outcome.provider != FilterProvider.STANDARD) {
            cleanStreak = 0
            return Decision(outcome.provider, outcome.summary)
        }
        if (filtered && ++cleanStreak < downgradeAfter) {
            return Decision(current, "נשמר הזיהוי הקודם, ממתין לאימות נוסף לפני שינוי")
        }
        cleanStreak = 0
        return Decision(outcome.provider, outcome.summary)
    }
}

/** When the next probe round runs. */
internal object ProbeSchedule {
    private val RETRY_MS = longArrayOf(3_000, 10_000, 30_000, 60_000, 120_000)
    const val CONFIRM_MS = 5_000L
    const val VERIFY_MS = 300_000L

    /** [attempt] counts consecutive inconclusive rounds so far (0 after a conclusive one). */
    fun nextDelayMs(attempt: Int, outcome: ProbeOutcome, pendingDowngrade: Boolean): Long = when {
        !outcome.conclusive -> RETRY_MS[attempt.coerceIn(0, RETRY_MS.lastIndex)]
        pendingDowngrade -> CONFIRM_MS
        else -> VERIFY_MS
    }
}
