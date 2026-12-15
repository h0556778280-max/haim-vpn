package com.example.settings.ui.components

import com.example.settings.model.DomainListType
import com.example.settings.model.DomainRuleEntity
import org.junit.Assert.*
import org.junit.Test

class LabelsTest {
    @Test fun bytesAreFormattedCompactly() {
        assertEquals("512B", formatBytesCompact(512))
        assertEquals("1.5KB", formatBytesCompact(1536))
        assertEquals("2.0MB", formatBytesCompact(2L * 1024 * 1024))
        assertEquals("3.00GB", formatBytesCompact(3L * 1024 * 1024 * 1024))
    }

    @Test fun nonPositiveTimestampIsBlank() {
        assertEquals("", formatTimeOnly(0))
        assertEquals("", formatTimeOnly(-5))
    }

    @Test fun urlPathDetection() {
        assertFalse(inputContainsUrlPath(""))
        assertFalse(inputContainsUrlPath("example.com"))
        assertFalse(inputContainsUrlPath("https://example.com/"))
        assertFalse(inputContainsUrlPath("example.com/?q=1"))
        assertTrue(inputContainsUrlPath("example.com/a"))
        assertTrue(inputContainsUrlPath("https://example.com/a/b?x=1"))
    }

    @Test fun ruleDisplayJoinsHostAndPath() {
        val host = DomainRuleEntity(pattern = "a.com", listType = DomainListType.BLACKLIST)
        assertEquals("a.com", host.fullRuleDisplay())
        assertEquals("a.com/x", host.copy(pathPattern = "/x").fullRuleDisplay())
        assertEquals("a.com", host.copy(pathPattern = " ").fullRuleDisplay())
    }
}
