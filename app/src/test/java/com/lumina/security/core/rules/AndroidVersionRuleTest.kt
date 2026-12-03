package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Test

class AndroidVersionRuleTest {
    @Test
    fun currentReleaseIsOk() {
        val finding = AndroidVersionRule.evaluate(testSnapshot(sdkInt = 36, release = "16"))
        assertEquals(CheckId.ANDROID_VERSION, finding.id)
        assertEquals(Severity.OK, finding.severity)
        assertEquals(Confidence.HIGH, finding.confidence)
        assertEquals("Android 16 (API 36).", finding.evidence)
    }

    @Test
    fun android14IsLow() {
        val finding = AndroidVersionRule.evaluate(testSnapshot(sdkInt = 34, release = "14"))
        assertEquals(Severity.LOW, finding.severity)
    }

    @Test
    fun android12IsMedium() {
        val finding = AndroidVersionRule.evaluate(testSnapshot(sdkInt = 31, release = "12"))
        assertEquals(Severity.MEDIUM, finding.severity)
    }

    @Test
    fun belowAndroid10IsHigh() {
        val finding = AndroidVersionRule.evaluate(testSnapshot(sdkInt = 28, release = "9"))
        assertEquals(Severity.HIGH, finding.severity)
        assertFalse(finding.limitations.contains("infectado", ignoreCase = true))
    }
}
