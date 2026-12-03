package com.lumina.security.core.rules

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class SecureLockRuleTest {
    @Test
    fun secureLockIsOk() {
        val finding = SecureLockRule.evaluate(testSnapshot(deviceSecure = true))
        assertEquals(Severity.OK, finding.severity)
        assertEquals(Confidence.HIGH, finding.confidence)
    }

    @Test
    fun missingLockIsHigh() {
        val finding = SecureLockRule.evaluate(testSnapshot(deviceSecure = false))
        assertEquals(Severity.HIGH, finding.severity)
        assertTrue(finding.remediation.contains("PIN"))
    }

    @Test
    fun unreadableLockIsNotReportedAsOff() {
        val finding = SecureLockRule.evaluate(testSnapshot(deviceSecure = null))
        assertEquals(Severity.MEDIUM, finding.severity)
        assertEquals(Confidence.LOW, finding.confidence)
        assertTrue(finding.explanation.contains("No se pudo"))
    }
}
