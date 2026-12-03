package com.lumina.security.core.rules

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class DeveloperOptionsRuleTest {
    @Test
    fun disabledIsOk() {
        val finding = DeveloperOptionsRule.evaluate(testSnapshot(developerOptionsEnabled = false))
        assertEquals(Severity.OK, finding.severity)
    }

    @Test
    fun enabledIsLowAndNotAnInfection() {
        val finding = DeveloperOptionsRule.evaluate(testSnapshot(developerOptionsEnabled = true))
        assertEquals(Severity.LOW, finding.severity)
        assertEquals(Confidence.HIGH, finding.confidence)
        assertFalse(finding.explanation.contains("infección", ignoreCase = true))
    }

    @Test
    fun unreadableIsInfo() {
        val finding = DeveloperOptionsRule.evaluate(testSnapshot(developerOptionsEnabled = null))
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.LOW, finding.confidence)
    }
}
