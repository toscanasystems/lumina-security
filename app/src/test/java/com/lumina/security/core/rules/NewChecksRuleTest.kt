package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class NewChecksRuleTest {
    @Test
    fun vpnOnIsInformationalAndVpnOffIsOk() {
        val on = VpnRule.evaluate(testSnapshot(vpnActive = true))
        val off = VpnRule.evaluate(testSnapshot(vpnActive = false))
        assertEquals(CheckId.VPN, on.id)
        assertEquals(Severity.INFO, on.severity)
        assertEquals(Severity.OK, off.severity)
        assertFalse(on.explanation.contains("Pegasus", ignoreCase = true))
    }

    @Test
    fun unreadableVpnDoesNotClaimItIsOff() {
        val finding = VpnRule.evaluate(testSnapshot(vpnActive = null))
        assertEquals(Confidence.LOW, finding.confidence)
        assertTrue(finding.explanation.contains("no se puede decir"))
        assertFalse(finding.evidence.contains("desactivada", ignoreCase = true))
    }

    @Test
    fun userCertificatesEmptyOkAndPresentLow() {
        val empty = UserCertificatesRule.evaluate(testSnapshot(userCertificateSubjects = emptyList()))
        val present = UserCertificatesRule.evaluate(
            testSnapshot(userCertificateSubjects = listOf("CN=Trabajo")),
        )
        assertEquals(Severity.OK, empty.severity)
        assertEquals(Severity.LOW, present.severity)
        assertTrue(present.evidence.contains("CN=Trabajo"))
        assertTrue(present.evidence.contains("1"))
        assertFalse(present.explanation.contains("infectado", ignoreCase = true))
    }

    @Test
    fun unreadableCertificateStoreDoesNotClaimZero() {
        val finding = UserCertificatesRule.evaluate(testSnapshot(userCertificateSubjects = null))
        assertEquals(Confidence.LOW, finding.confidence)
        assertTrue(finding.explanation.contains("No se asume"))
    }

    @Test
    fun accessibilityOffIsOkAndEnabledServicesAreMedium() {
        val off = AccessibilityServicesRule.evaluate(
            testSnapshot(accessibilityEnabled = false, accessibilityServices = listOf("com.ejemplo/.Servicio")),
        )
        val on = AccessibilityServicesRule.evaluate(
            testSnapshot(accessibilityEnabled = true, accessibilityServices = listOf("com.ejemplo/.Servicio")),
        )
        assertEquals(Severity.OK, off.severity)
        assertEquals(Severity.MEDIUM, on.severity)
        assertEquals(Confidence.HIGH, on.confidence)
        assertTrue(on.evidence.contains("com.ejemplo/.Servicio"))
        assertTrue(on.remediation.isNotBlank())
        assertTrue(on.limitations.isNotBlank())
    }

    @Test
    fun unreadableAccessibilityDoesNotAssumeOff() {
        val finding = AccessibilityServicesRule.evaluate(
            testSnapshot(accessibilityEnabled = null, accessibilityServices = null),
        )
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.LOW, finding.confidence)
        assertTrue(finding.explanation.contains("No se asume"))
    }

    @Test
    fun developerAndWirelessTogetherIsMedium() {
        val finding = DeveloperWirelessDebugRule.evaluate(
            testSnapshot(developerOptionsEnabled = true, adbWifiEnabled = true),
        )
        assertEquals(CheckId.DEVELOPER_WIRELESS_DEBUG, finding.id)
        assertEquals(Severity.MEDIUM, finding.severity)
        assertEquals(Confidence.HIGH, finding.confidence)
    }

    @Test
    fun developerOffMeansTheCombinationIsOff() {
        val finding = DeveloperWirelessDebugRule.evaluate(
            testSnapshot(developerOptionsEnabled = false, adbWifiEnabled = null),
        )
        assertEquals(Severity.OK, finding.severity)
        assertTrue(finding.evidence.contains("no leída"))
    }

    @Test
    fun unreadableWirelessDoesNotClaimItIsOff() {
        val finding = DeveloperWirelessDebugRule.evaluate(
            testSnapshot(developerOptionsEnabled = true, adbWifiEnabled = null),
        )
        assertEquals(Severity.INFO, finding.severity)
        assertEquals(Confidence.LOW, finding.confidence)
        assertTrue(finding.explanation.contains("no asume"))
        assertTrue(finding.limitations.contains("Android 11"))
    }
}
