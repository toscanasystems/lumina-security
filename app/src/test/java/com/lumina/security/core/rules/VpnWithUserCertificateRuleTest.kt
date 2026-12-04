package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.ScorePolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class VpnWithUserCertificateRuleTest {
    @Test
    fun bothReadsTogetherAreMediumAndDoNotNameAPackage() {
        val finding = VpnWithUserCertificateRule.evaluate(
            testSnapshot(vpnActive = true, userCertificateSubjects = listOf("CN=Trabajo")),
        )
        assertEquals(CheckId.VPN_WITH_USER_CERTIFICATE, finding.id)
        assertEquals(Severity.MEDIUM, finding.severity)
        assertEquals(VpnWithUserCertificateRule.maxExposure, finding.exposure)
        assertEquals(
            ScorePolicy.impact(Severity.MEDIUM) * ScorePolicy.exposureWeight(VpnWithUserCertificateRule.maxExposure),
            VpnWithUserCertificateRule.ceiling().points(),
        )
        assertTrue(finding.explanation.contains("interceptar tráfico"))
        assertEquals("VPN activa y certificados de usuario: 1.", finding.evidence)
        assertFalse(finding.evidence.contains("CN="))
        assertFalse(finding.evidence.contains("com."))
    }

    @Test
    fun vpnAloneOrACertificateAloneStaysClear() {
        val vpnOnly = VpnWithUserCertificateRule.evaluate(
            testSnapshot(vpnActive = true, userCertificateSubjects = emptyList()),
        )
        val certificateOnly = VpnWithUserCertificateRule.evaluate(
            testSnapshot(vpnActive = false, userCertificateSubjects = listOf("CN=Trabajo")),
        )
        assertEquals(Severity.OK, vpnOnly.severity)
        assertEquals(Severity.OK, certificateOnly.severity)
    }

    @Test
    fun anUnreadHalfDoesNotClaimTheCombinationIsAbsent() {
        val unreadVpn = VpnWithUserCertificateRule.evaluate(
            testSnapshot(vpnActive = null, userCertificateSubjects = listOf("CN=Trabajo")),
        )
        val unreadCertificates = VpnWithUserCertificateRule.evaluate(
            testSnapshot(vpnActive = true, userCertificateSubjects = null),
        )
        assertEquals(Severity.INFO, unreadVpn.severity)
        assertEquals(Severity.INFO, unreadCertificates.severity)
        assertTrue(unreadVpn.explanation.contains("No se afirma"))
    }
}
