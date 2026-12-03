package com.lumina.security.core.rules

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.SecurityPolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.LocalDate

class SecurityPatchRuleTest {
    private val observed = LocalDate.parse("2026-12-03")

    @Test
    fun freshPatchIsOk() {
        val patch = observed.minusDays(SecurityPolicy.PATCH_STALE_DAYS).toString()
        val finding = SecurityPatchRule.evaluate(
            testSnapshot(securityPatch = patch, observedAt = observed.toString()),
        )
        assertEquals(Severity.OK, finding.severity)
        assertEquals(Confidence.HIGH, finding.confidence)
    }

    @Test
    fun patchJustOverStaleThresholdIsMedium() {
        val patch = observed.minusDays(SecurityPolicy.PATCH_STALE_DAYS + 1).toString()
        val finding = SecurityPatchRule.evaluate(
            testSnapshot(securityPatch = patch, observedAt = observed.toString()),
        )
        assertEquals(Severity.MEDIUM, finding.severity)
    }

    @Test
    fun patchAtCriticalThresholdStaysMedium() {
        val patch = observed.minusDays(SecurityPolicy.PATCH_CRITICAL_DAYS).toString()
        val finding = SecurityPatchRule.evaluate(
            testSnapshot(securityPatch = patch, observedAt = observed.toString()),
        )
        assertEquals(Severity.MEDIUM, finding.severity)
    }

    @Test
    fun patchBeyondCriticalThresholdIsHigh() {
        val patch = observed.minusDays(SecurityPolicy.PATCH_CRITICAL_DAYS + 1).toString()
        val finding = SecurityPatchRule.evaluate(
            testSnapshot(securityPatch = patch, observedAt = observed.toString()),
        )
        assertEquals(Severity.HIGH, finding.severity)
    }

    @Test
    fun missingPatchDoesNotInventADate() {
        val finding = SecurityPatchRule.evaluate(testSnapshot(securityPatch = null))
        assertEquals(Severity.MEDIUM, finding.severity)
        assertEquals(Confidence.LOW, finding.confidence)
        assertTrue(finding.evidence.contains("no está disponible"))
    }

    @Test
    fun yearMonthLowersConfidence() {
        val finding = SecurityPatchRule.evaluate(
            testSnapshot(securityPatch = "2026-11", observedAt = "2026-12-03"),
        )
        assertEquals(Severity.OK, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
        assertTrue(finding.evidence.contains("día se asumió"))
    }

    @Test
    fun futurePatchIsClockSkewNotACleanBill() {
        val finding = SecurityPatchRule.evaluate(
            testSnapshot(securityPatch = "2027-01-01", observedAt = "2026-12-03"),
        )
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.MEDIUM, finding.confidence)
    }

    @Test
    fun unparseablePatchStaysLowConfidence() {
        val finding = SecurityPatchRule.evaluate(testSnapshot(securityPatch = "desconocido"))
        assertEquals(Confidence.LOW, finding.confidence)
        assertEquals(Severity.MEDIUM, finding.severity)
    }
}
