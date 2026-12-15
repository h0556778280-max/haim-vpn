package com.example.domain

import android.content.pm.PackageManager
import android.content.pm.SigningInfo
import android.os.Build
import java.security.MessageDigest

/**
 * What the platform reports about an installed package's signing certificates.
 * [primarySha256] is the canonical digest of the current signer set;
 * [historySha256s] holds earlier single-signer digests that Android itself verified
 * through APK Signature Scheme v3 key rotation.
 */
data class PackageSignatureInfo(
    val primarySha256: String,
    val historySha256s: Set<String> = emptySet()
)

object AppSignatureVerifier {

    private const val HEX_DIGITS = "0123456789ABCDEF"
    private const val SIGNER_SEPARATOR = ":"

    /** Upper-case hex SHA-256 of one DER certificate. */
    fun computeSingleCertSha256(certBytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(certBytes)
        return buildString(digest.size * 2) {
            for (byte in digest) {
                val value = byte.toInt() and 0xFF
                append(HEX_DIGITS[value shr 4])
                append(HEX_DIGITS[value and 0x0F])
            }
        }
    }

    /**
     * Order-independent digest of a signer set: per-cert digests, de-duplicated,
     * sorted and joined with ':'. Empty input gives an empty string.
     */
    fun computeCanonicalSha256(certBytesList: List<ByteArray>): String =
        certBytesList.asSequence()
            .map(::computeSingleCertSha256)
            .distinct()
            .sorted()
            .joinToString(SIGNER_SEPARATOR)

    /**
     * True when [recordedSha256] still identifies the installed package: either it equals the
     * current signer digest, or it appears in the platform-verified rotation history.
     */
    fun matchesRecordedSignature(recordedSha256: String, current: PackageSignatureInfo): Boolean {
        if (recordedSha256.isBlank() || current.primarySha256.isBlank()) return false
        return recordedSha256 == current.primarySha256 || recordedSha256 in current.historySha256s
    }

    /** Reads the package's current signature info, or null if it is missing or unreadable. */
    fun readPackageSignatureInfo(
        packageManager: PackageManager,
        packageName: String
    ): PackageSignatureInfo? = runCatching {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            readModern(packageManager, packageName)
        } else {
            readLegacy(packageManager, packageName)
        }
    }.getOrNull()

    private fun readModern(packageManager: PackageManager, packageName: String): PackageSignatureInfo? {
        val info = packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNING_CERTIFICATES)
        val signing: SigningInfo = info.signingInfo ?: return null
        val primary = computeCanonicalSha256(signing.apkContentsSigners.orEmpty().map { it.toByteArray() })
        if (primary.isEmpty()) return null
        // Rotation history is only meaningful for a single signer lineage.
        val history = if (signing.hasMultipleSigners()) {
            emptySet()
        } else {
            signing.signingCertificateHistory.orEmpty()
                .map { computeSingleCertSha256(it.toByteArray()) }
                .toSet()
        }
        return PackageSignatureInfo(primary, history)
    }

    @Suppress("DEPRECATION")
    private fun readLegacy(packageManager: PackageManager, packageName: String): PackageSignatureInfo? {
        val info = packageManager.getPackageInfo(packageName, PackageManager.GET_SIGNATURES)
        val primary = computeCanonicalSha256(info.signatures.orEmpty().map { it.toByteArray() })
        return primary.takeIf { it.isNotEmpty() }?.let { PackageSignatureInfo(it) }
    }
}
