package com.lumina.security.core.report

import com.lumina.security.core.model.DeviceAdminSight
import com.lumina.security.core.rules.DeviceAdminsRule
import com.lumina.security.core.rules.NotificationListenersRule
import com.lumina.security.core.rules.testSnapshot
import com.lumina.security.core.security.RiskScoreCalculator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class PrivacyHeadlineTest {
    @Test
    fun twoListenersAndOneAdminStateBothFacts() {
        val listeners = NotificationListenersRule.evaluate(
            testSnapshot(notificationListeners = listOf("com.ejemplo.oyente", "com.otro.oyente")),
        )
        val admins = DeviceAdminsRule.evaluate(
            testSnapshot(deviceAdmins = listOf(DeviceAdminSight("com.ejemplo.admin", systemApp = false))),
        )
        val findings = listOf(listeners, admins)
        val headline = PrivacyHeadline.fromFindings(findings)
        assertEquals(
            "2 aplicaciones pueden leer tus notificaciones. 1 puede administrar el teléfono.",
            headline,
        )
        assertSameOnScreenAndReport(findings, headline)
        assertNoAlarmWords(headline)
        assertFalse(headline.contains("com.ejemplo"))
    }

    @Test
    fun zeroOnBothSaysThereIsNoFinding() {
        val findings = listOf(
            NotificationListenersRule.evaluate(testSnapshot(notificationListeners = emptyList())),
            DeviceAdminsRule.evaluate(testSnapshot(deviceAdmins = emptyList())),
        )
        val headline = PrivacyHeadline.fromFindings(findings)
        assertEquals(PrivacyHeadline.NONE, headline)
        assertSameOnScreenAndReport(findings, headline)
    }

    @Test
    fun failedReadingSaysItCouldNotBeChecked() {
        val findings = listOf(
            NotificationListenersRule.evaluate(testSnapshot(notificationListeners = null)),
            DeviceAdminsRule.evaluate(testSnapshot(deviceAdmins = emptyList())),
        )
        val headline = PrivacyHeadline.fromFindings(findings)
        assertEquals(PrivacyHeadline.UNREAD, headline)
        assertSameOnScreenAndReport(findings, headline)
    }

    @Test
    fun singularAndPluralStayCorrect() {
        assertEquals(
            "1 aplicación puede leer tus notificaciones.",
            PrivacyHeadline.sentence(listeners = 1, admins = 0),
        )
        assertEquals(
            "2 aplicaciones pueden leer tus notificaciones.",
            PrivacyHeadline.sentence(listeners = 2, admins = 0),
        )
        assertEquals(
            "1 aplicación puede administrar el teléfono.",
            PrivacyHeadline.sentence(listeners = 0, admins = 1),
        )
        assertEquals(
            "2 aplicaciones pueden administrar el teléfono.",
            PrivacyHeadline.sentence(listeners = 0, admins = 2),
        )
        assertEquals(
            "1 aplicación puede leer tus notificaciones. 1 puede administrar el teléfono.",
            PrivacyHeadline.sentence(listeners = 1, admins = 1),
        )
        listOf(0, 1, 2).flatMap { listeners ->
            listOf(0, 1, 2).map { admins -> PrivacyHeadline.sentence(listeners, admins) }
        }.forEach { headline -> assertNoAlarmWords(headline) }
    }

    private fun assertSameOnScreenAndReport(
        findings: List<com.lumina.security.core.model.Finding>,
        headline: String,
    ) {
        val screen = PrivacyHeadline.fromFindings(findings)
        val score = RiskScoreCalculator.calculate(findings)
        val report = ScanReport.from(findings, score, recordedAtEpochMillis = 1_700_000_000_000, appVersion = "0.2.0")
        val text = ScanReportText.render(report)
        val markdown = ScanReportMarkdown.render(report)
        assertEquals(headline, screen)
        assertEquals(headline, report.headline)
        assertTrue(text.indexOf(headline) < text.indexOf("Puntuación visible:"))
        assertTrue(markdown.indexOf(headline) < markdown.indexOf("Puntuación visible:"))
    }

    private fun assertNoAlarmWords(headline: String) {
        assertFalse(headline.contains("peligrosa", ignoreCase = true))
        assertFalse(headline.contains("malware", ignoreCase = true))
        assertFalse(headline.contains("infección", ignoreCase = true))
        assertFalse(headline.contains("infeccion", ignoreCase = true))
    }
}