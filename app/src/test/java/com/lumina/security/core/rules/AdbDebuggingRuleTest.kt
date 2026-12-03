package com.lumina.security.core.rules

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class AdbDebuggingRuleTest {
    @Test
    fun bothOffIsOk() {
        val finding = AdbDebuggingRule.evaluate(
            testSnapshot(adbEnabled = false, adbWifiEnabled = false),
        )
        assertEquals(Severity.OK, finding.severity)
        assertEquals(Confidence.HIGH, finding.confidence)
    }

    @Test
    fun usbOnIsMedium() {
        val finding = AdbDebuggingRule.evaluate(
            testSnapshot(adbEnabled = true, adbWifiEnabled = false),
        )
        assertEquals(Severity.MEDIUM, finding.severity)
        assertTrue(finding.remediation.contains("revoca", ignoreCase = true))
    }

    @Test
    fun wirelessOnIsMediumEvenIfUsbIsOff() {
        val finding = AdbDebuggingRule.evaluate(
            testSnapshot(adbEnabled = false, adbWifiEnabled = true),
        )
        assertEquals(Severity.MEDIUM, finding.severity)
    }

    @Test
    fun unreadWirelessDoesNotClaimItIsOff() {
        val finding = AdbDebuggingRule.evaluate(
            testSnapshot(adbEnabled = false, adbWifiEnabled = null),
        )
        assertEquals(Severity.OK, finding.severity)
        assertTrue(finding.limitations.contains("no afirma"))
    }

    @Test
    fun bothUnreadDoesNotAssumeOff() {
        val finding = AdbDebuggingRule.evaluate(
            testSnapshot(adbEnabled = null, adbWifiEnabled = null),
        )
        assertEquals(Severity.MEDIUM, finding.severity)
        assertEquals(Confidence.LOW, finding.confidence)
    }
}
