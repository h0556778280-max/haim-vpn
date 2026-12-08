package com.example

import com.example.domain.AppSignatureVerifier
import com.example.domain.PackageSignatureInfo
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AppSignatureVerifierTest {

    @Test
    fun `canonical sha256 is deterministic regardless of signer order`() {
        val certA = "signing-cert-ghg-v1".toByteArray()
        val certB = "signing-cert-secondary".toByteArray()

        val single = AppSignatureVerifier.computeCanonicalSha256(listOf(certA))
        assertEquals(64, single.length)
        assertEquals(single, AppSignatureVerifier.computeCanonicalSha256(listOf(certA, certA)))

        val multi1 = AppSignatureVerifier.computeCanonicalSha256(listOf(certA, certB))
        val multi2 = AppSignatureVerifier.computeCanonicalSha256(listOf(certB, certA))
        assertEquals(multi1, multi2)
        assertNotEquals(single, multi1)
    }

    @Test
    fun `reinstall with same signature matches and different signature triggers mismatch`() {
        val originalBytes = "original-ghg-keystore-cert".toByteArray()
        val recordedSha = AppSignatureVerifier.computeCanonicalSha256(listOf(originalBytes))

        val sameReinstall = PackageSignatureInfo(
            primarySha256 = AppSignatureVerifier.computeCanonicalSha256(listOf(originalBytes))
        )
        assertTrue(AppSignatureVerifier.matchesRecordedSignature(recordedSha, sameReinstall))

        val spoofedBytes = "tampered-ghg-keystore-cert".toByteArray()
        val spoofedReinstall = PackageSignatureInfo(
            primarySha256 = AppSignatureVerifier.computeCanonicalSha256(listOf(spoofedBytes))
        )
        assertFalse(AppSignatureVerifier.matchesRecordedSignature(recordedSha, spoofedReinstall))
    }

    @Test
    fun `verified key rotation history preserves trust while unverified signer fails`() {
        val oldBytes = "developer-old-cert".toByteArray()
        val newBytes = "developer-rotated-cert".toByteArray()
        val oldSha = AppSignatureVerifier.computeSingleCertSha256(oldBytes)
        val newSha = AppSignatureVerifier.computeSingleCertSha256(newBytes)

        val rotatedPackage = PackageSignatureInfo(
            primarySha256 = newSha,
            historySha256s = setOf(oldSha, newSha)
        )
        assertTrue(AppSignatureVerifier.matchesRecordedSignature(oldSha, rotatedPackage))

        val unrelatedStoredSha = AppSignatureVerifier.computeSingleCertSha256("other-dev-cert".toByteArray())
        assertFalse(AppSignatureVerifier.matchesRecordedSignature(unrelatedStoredSha, rotatedPackage))
    }
}
