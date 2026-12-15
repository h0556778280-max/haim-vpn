package com.example.data.repository

import android.content.Context

/**
 * Decides whether a package's signature has to be read again. A package's signing certificate can only change
 * when the package itself is updated or reinstalled, which always moves its `lastUpdateTime`; so while that
 * timestamp equals the one recorded at the last successful check, the expensive signature lookup is skipped.
 */
internal object SignatureCheckGate {
    fun needsCheck(verifiedAt: Long?, lastUpdateTime: Long?): Boolean =
        verifiedAt == null || lastUpdateTime == null || verifiedAt != lastUpdateTime
}

/** `lastUpdateTime` of every package at the moment its signature was last verified. Not part of the database. */
internal class VerifiedStamps(context: Context) {
    private val prefs = context.getSharedPreferences("netwall_signature_stamps", Context.MODE_PRIVATE)

    fun get(packageName: String): Long? =
        if (prefs.contains(packageName)) prefs.getLong(packageName, 0L) else null

    fun put(packageName: String, lastUpdateTime: Long) {
        prefs.edit().putLong(packageName, lastUpdateTime).apply()
    }

    fun remove(packageName: String) {
        if (prefs.contains(packageName)) prefs.edit().remove(packageName).apply()
    }
}
