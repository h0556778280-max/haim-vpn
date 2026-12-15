package com.example.data.repository

import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class SignatureCheckGateTest {
    @Test fun neverVerifiedNeedsCheck() = assertTrue(SignatureCheckGate.needsCheck(null, 100L))
    @Test fun unreadableUpdateTimeNeedsCheck() = assertTrue(SignatureCheckGate.needsCheck(100L, null))
    @Test fun updatedSinceLastCheckNeedsCheck() = assertTrue(SignatureCheckGate.needsCheck(100L, 200L))
    @Test fun unchangedSinceLastCheckIsSkipped() = assertFalse(SignatureCheckGate.needsCheck(100L, 100L))
}
