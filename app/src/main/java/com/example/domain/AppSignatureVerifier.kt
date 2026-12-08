package com.example.domain

import android.content.pm.PackageManager
import android.os.Build
import java.security.MessageDigest

data class PackageSignatureInfo(
    val primarySha256: String,
    val historySha256s: Set<String> = emptySet()
)

object AppSignatureVerifier {

    fun computeSingleCertSha256(certBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
        val sb = StringBuilder(digest.size * 2)
        for (b in digest) {
            val v = b.toInt() and 0xFF
            sb.append(HEX_CHARS[v ushr 4])
            sb.append(HEX_CHARS[v and 0x0F])
        }
        return sb.toString()
    }

    fun computeCanonicalSha256(certBytesList: List<ByteArray>): String {
        if (certBytesList.isEmpty()) return ""
        return certBytesList
            .map { computeSingleCertSha256(it) }
            .distinct()
            .sorted()
            .joinToString(":")
    }

    fun matchesRecordedSignature(
        recordedSha256: String,
        current: PackageSignatureInfo
    ): Boolean {
        if (recordedSha256.isBlank() || current.primarySha256.isBlank()) return false
        if (recordedSha256 == current.primarySha256) return true
        // Support verified APK Signature Scheme v3 key rotation history (only valid when Android
        // verified the proof-of-rotation signed by the previous key).
        return current.historySha256s.isNotEmpty() && recordedSha256 in current.historySha256s
    }

    @Suppress("DEPRECATION")
    fun readPackageSignatureInfo(
        packageManager: PackageManager,
        packageName: String
    ): PackageSignatureInfo? {
        return runCatching {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val pkgInfo = packageManager.getPackageInfo(
                    packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                )
                val signingInfo = pkgInfo.signingInfo ?: return@runCatching null
                val currentCerts = signingInfo.apkContentsSigners
                    ?.map { it.toByteArray() }
                    .orEmpty()
                val primary = computeCanonicalSha256(currentCerts)
                if (primary.isEmpty()) return@runCatching null
                val history = if (!signingInfo.hasMultipleSigners()) {
                    signingInfo.signingCertificateHistory
                        ?.map { computeSingleCertSha256(it.toByteArray()) }
                        ?.toSet()
                        .orEmpty()
                } else {
                    emptySet()
                }
                PackageSignatureInfo(primarySha256 = primary, historySha256s = history)
            } else {
                val pkgInfo = packageManager.getPackageInfo(
                    packageName,
                    PackageManager.GET_SIGNATURES
                )
                val certs = pkgInfo.signatures
                    ?.map { it.toByteArray() }
                    .orEmpty()
                val primary = computeCanonicalSha256(certs)
                if (primary.isEmpty()) return@runCatching null
                PackageSignatureInfo(primarySha256 = primary, historySha256s = emptySet())
            }
        }.getOrNull()
    }

    private const val HEX_CHARS = "0123456789ABCDEF"
}
