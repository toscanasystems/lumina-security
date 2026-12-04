package com.lumina.security.core.rules

import com.lumina.security.core.history.ScanHistoryCodec
import com.lumina.security.core.history.ScanRecord
import com.lumina.security.core.model.DeviceAdminSight
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.RiskScoreCalculator
import com.lumina.security.core.security.ScorePolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivacyWatchRulesTest {
    @Test
    fun anActiveNotificationListenerIsMediumAndNamesThePackage() {
        val finding = NotificationListenersRule.evaluate(
            testSnapshot(notificationListeners = listOf("com.ejemplo.oyente")),
        )
        assertEquals(Severity.MEDIUM, finding.severity)
        assertEquals(NotificationListenersRule.maxExposure, finding.exposure)
        assertTrue(finding.evidence.contains("com.ejemplo.oyente"))
        assertTrue(finding.explanation.contains("notificaciones"))
        assertTrue(finding.limitations.contains("No se lee el contenido"))
    }

    @Test
    fun noNotificationListenersIsClear() {
        val finding = NotificationListenersRule.evaluate(
            testSnapshot(notificationListeners = emptyList()),
        )
        assertEquals(Severity.OK, finding.severity)
        assertTrue(finding.evidence.contains("ninguno"))
    }

    @Test
    fun anUnreadableNotificationListDoesNotClaimThereAreNone() {
        val finding = NotificationListenersRule.evaluate(
            testSnapshot(notificationListeners = null),
        )
        assertEquals(Severity.INFO, finding.severity)
        assertTrue(finding.explanation.contains("No se afirma que no haya ninguno"))
        assertFalse(finding.evidence.contains("ninguno"))
    }

    @Test
    fun aNonSystemDeviceAdminIsHigh() {
        val finding = DeviceAdminsRule.evaluate(
            testSnapshot(
                deviceAdmins = listOf(DeviceAdminSight("com.ejemplo.admin", systemApp = false)),
            ),
        )
        assertEquals(Severity.HIGH, finding.severity)
        assertEquals(DeviceAdminsRule.maxExposure, finding.exposure)
        assertTrue(finding.evidence.contains("com.ejemplo.admin"))
        assertTrue(finding.explanation.contains("borrar sus datos"))
        assertTrue(finding.remediation.contains("pantalla de administradores"))
    }

    @Test
    fun onlySystemDeviceAdminsStayClear() {
        val finding = DeviceAdminsRule.evaluate(
            testSnapshot(
                deviceAdmins = listOf(DeviceAdminSight("com.android.system", systemApp = true)),
            ),
        )
        assertEquals(Severity.OK, finding.severity)
    }

    @Test
    fun theoreticalMaximumGrowsAndOneHighFindingDoesNotFillTheScale() {
        val deviceHealth = SecurityRules.defaults
            .filter { !it.id.startsWith("privacy.") }
            .sumOf { it.ceiling().points() }
        val maximum = SecurityRules.theoreticalMaximum
        assertEquals(
            deviceHealth +
                NotificationListenersRule.ceiling().points() +
                DeviceAdminsRule.ceiling().points() +
                VpnWithUserCertificateRule.ceiling().points(),
            maximum,
        )
        assertTrue(maximum > deviceHealth)
        val score = RiskScoreCalculator.calculate(
            listOf(
                DeviceAdminsRule.evaluate(
                    testSnapshot(deviceAdmins = listOf(DeviceAdminSight("com.ejemplo.admin", systemApp = false))),
                ),
            ),
        )
        assertTrue(score.score < ScorePolicy.MAX_SCORE)
        assertEquals(ScorePolicy.visibleScore(score.uncappedSum, maximum), score.score)
    }

    @Test
    fun packageNamesStayOutOfTheHistoryFile() {
        val listener = NotificationListenersRule.evaluate(
            testSnapshot(notificationListeners = listOf("com.ejemplo.oyente")),
        )
        val admin = DeviceAdminsRule.evaluate(
            testSnapshot(deviceAdmins = listOf(DeviceAdminSight("com.ejemplo.admin", systemApp = false))),
        )
        val score = RiskScoreCalculator.calculate(listOf(listener, admin))
        val record = ScanRecord.from(
            findings = listOf(listener, admin),
            score = score,
            recordedAtEpochMillis = 1L,
            appVersion = "0.2.0",
        )
        val stored = ScanHistoryCodec.encode(listOf(record)).decodeToString()
        assertFalse(stored.contains("com.ejemplo.oyente"))
        assertFalse(stored.contains("com.ejemplo.admin"))
        assertTrue(stored.contains("1 oyente"))
        assertTrue(stored.contains("1 administrador no de sistema"))
        assertTrue(stored.contains(listener.id))
        assertTrue(stored.contains(admin.id))
    }
}
