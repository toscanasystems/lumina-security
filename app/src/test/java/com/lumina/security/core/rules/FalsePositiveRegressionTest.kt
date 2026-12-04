package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Severity
import com.lumina.security.core.rules.SecurityRules
import com.lumina.security.core.security.ProductLimits
import com.lumina.security.core.security.RiskScoreCalculator
import com.lumina.security.core.security.ScorePolicy
import com.lumina.security.domain.DeviceSnapshotSource
import com.lumina.security.domain.ScanDeviceUseCase
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FalsePositiveRegressionTest {
    @Test
    fun loneUserCertificateStaysLowAndDoesNotImplyInterception() {
        val findings = ScanDeviceUseCase(
            CountingSource(testSnapshot(userCertificateSubjects = listOf("CN=Trabajo"))),
        ).execute()
        val certificate = findings.single { it.id == CheckId.USER_CERTIFICATES }
        val others = findings.filter { it.id != CheckId.USER_CERTIFICATES }

        assertEquals(Severity.LOW, certificate.severity)
        assertEquals(Exposure.HIGH, certificate.exposure)
        assertTrue(certificate.explanation.contains("severidad es baja"))
        assertTrue(certificate.explanation.contains("no se calcula"))
        val combination = findings.single { it.id == CheckId.VPN_WITH_USER_CERTIFICATE }
        assertEquals(Severity.OK, combination.severity)
        assertTrue(others.filter { it.id != CheckId.VPN_WITH_USER_CERTIFICATE }.all { it.severity == Severity.OK })
        val score = RiskScoreCalculator.calculate(findings)
        assertEquals(36, score.uncappedSum)
        assertEquals(ScorePolicy.visibleScore(36, score.theoreticalMaximum), score.score)
    }

    @Test
    fun activeVpnStaysInformationalAndCompositeIsNotCalculated() {
        val vpn = VpnRule.evaluate(testSnapshot(vpnActive = true))
        val certificate = UserCertificatesRule.evaluate(
            testSnapshot(vpnActive = true, userCertificateSubjects = listOf("CN=Trabajo")),
        )

        assertEquals(Severity.INFO, vpn.severity)
        assertEquals(Exposure.LOW, vpn.exposure)
        assertTrue(vpn.explanation.contains("no se calcula"))
        assertTrue(vpn.limitations.contains(ProductLimits.VPN_ACTIVE_NETWORK_LIMIT))
        assertEquals(Severity.LOW, certificate.severity)
    }

    @Test
    fun debuggingFindingsStateDifferentScopes() {
        val channels = AdbDebuggingRule.evaluate(
            testSnapshot(adbEnabled = true, adbWifiEnabled = true),
        )
        val combination = DeveloperWirelessDebugRule.evaluate(
            testSnapshot(developerOptionsEnabled = true, adbWifiEnabled = true),
        )
        val switch = DeveloperOptionsRule.evaluate(
            testSnapshot(developerOptionsEnabled = true),
        )

        assertNotEquals(channels.explanation, combination.explanation)
        assertNotEquals(switch.explanation, combination.explanation)
        assertNotEquals(switch.explanation, channels.explanation)
        assertTrue(channels.explanation.contains("canales de depuración"))
        assertTrue(combination.explanation.contains("solo cuenta la combinación"))
        assertTrue(switch.explanation.contains("solo mira el interruptor"))
    }

    @Test
    fun threeMediumFindingsFromRealRulesSaturateTheScale() {
        val version = AndroidVersionRule.evaluate(testSnapshot(sdkInt = 31, release = "12"))
        val adb = AdbDebuggingRule.evaluate(
            testSnapshot(adbEnabled = true, adbWifiEnabled = false),
        )
        val accessibility = AccessibilityServicesRule.evaluate(
            testSnapshot(
                accessibilityEnabled = true,
                accessibilityServices = listOf("com.ejemplo/.Servicio"),
            ),
        )

        assertEquals(Severity.MEDIUM, version.severity)
        assertEquals(Exposure.MEDIUM, version.exposure)
        assertEquals(Severity.MEDIUM, adb.severity)
        assertEquals(Exposure.MEDIUM, adb.exposure)
        assertEquals(Severity.MEDIUM, accessibility.severity)
        assertEquals(Exposure.HIGH, accessibility.exposure)

        val score = RiskScoreCalculator.calculate(listOf(version, adb, accessibility))
        assertEquals(listOf(66, 44, 44), score.contributions.map { it.points })
        assertEquals(154, score.uncappedSum)
        assertEquals(ScorePolicy.visibleScore(154, SecurityRules.theoreticalMaximum), score.score)
        assertEquals("${score.score} de 100", score.shownLabel())
        assertEquals(
            "Suma interna 154 de ${SecurityRules.theoreticalMaximum}.",
            score.internalSumLabel(),
        )
        org.junit.Assert.assertNotEquals(100, score.score)
    }

    @Test
    fun allChecksOkScoreZero() {
        val findings = SecurityRules.defaults.map { it.evaluate(testSnapshot()) }
        assertTrue(findings.all { it.severity == Severity.OK })
        val score = RiskScoreCalculator.calculate(findings)
        assertEquals(0, score.uncappedSum)
        assertEquals(0, score.score)
        assertEquals("0 de 100", score.shownLabel())
    }

    @Test
    fun allChecksAtWorstStateScoreOneHundred() {
        val findings = SecurityRules.defaults.map { it.evaluate(worstSnapshot()) }
        val score = RiskScoreCalculator.calculate(findings)
        SecurityRules.defaults.forEach { rule ->
            val ceiling = rule.ceiling()
            assertEquals(ceiling.id, ceiling.points().toLong(), score.pointsFor(ceiling.id).toLong())
        }
        assertEquals(SecurityRules.theoreticalMaximum, score.uncappedSum)
        assertEquals(score.theoreticalMaximum, score.uncappedSum)
        assertEquals(100, score.score)
        assertEquals("100 de 100", score.shownLabel())
    }
}

private class CountingSource(
    private val snapshot: com.lumina.security.core.model.DeviceSnapshot,
) : DeviceSnapshotSource {
    override fun read() = snapshot
}
