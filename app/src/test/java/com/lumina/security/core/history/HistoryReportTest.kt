package com.lumina.security.core.history

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Severity
import com.lumina.security.core.report.ScanReport
import com.lumina.security.core.report.ScanReportText
import com.lumina.security.core.rules.DeveloperOptionsRule
import com.lumina.security.core.rules.testSnapshot
import com.lumina.security.core.security.RiskScoreCalculator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class HistoryReportTest {
    @Test
    fun newRecordReprintsTheReadValue() {
        val finding = DeveloperOptionsRule.evaluate(testSnapshot(developerOptionsEnabled = true))
        val score = RiskScoreCalculator.calculate(listOf(finding))
        val record = ScanRecord.from(
            findings = listOf(finding),
            score = score,
            recordedAtEpochMillis = 1_700_000_000_000,
            appVersion = "0.2.0",
        )
        val restored = ScanHistoryCodec.decode(ScanHistoryCodec.encode(listOf(record))).single()
        val text = ScanReportText.render(ScanReport.fromHistory(restored))
        assertEquals("Settings.Global.DEVELOPMENT_SETTINGS_ENABLED = 1.", restored.findings.single().readValue)
        assertTrue(text.contains("Evidencia: Settings.Global.DEVELOPMENT_SETTINGS_ENABLED = 1."))
        assertFalse(text.contains(ScanReport.MISSING_READ_VALUE))
    }

    @Test
    fun legacyRecordReprintsThatItHasNoReadValue() {
        val legacy = listOf(
            "LUMINA1",
            "1",
            "1700000000000\t0.2.0\t8\t36\t602\t1",
            "device.developer_options\tLOW\tHIGH\tLOW\t12",
        ).joinToString("\n")
        val restored = ScanHistoryCodec.decode(legacy.encodeToByteArray()).single()
        assertNull(restored.findings.single().readValue)
        val text = ScanReportText.render(ScanReport.fromHistory(restored))
        assertTrue(text.contains("Evidencia: ${ScanReport.MISSING_READ_VALUE}"))
        assertFalse(text.contains("DEVELOPMENT_SETTINGS_ENABLED"))
        assertFalse(text.contains("Lectura local, sin ruta"))
    }

    @Test
    fun historyReportStillListsElevenEntries() {
        val ids = listOf(
            CheckId.NOTIFICATION_LISTENERS,
            CheckId.DEVICE_ADMINS,
            CheckId.ANDROID_VERSION,
            CheckId.SECURITY_PATCH,
            CheckId.SECURE_LOCK,
            CheckId.DEVELOPER_OPTIONS,
            CheckId.ADB_DEBUGGING,
            CheckId.VPN,
            CheckId.USER_CERTIFICATES,
            CheckId.ACCESSIBILITY_SERVICES,
            CheckId.DEVELOPER_WIRELESS_DEBUG,
        )
        val record = ScanRecord(
            recordedAtEpochMillis = 1_700_000_000_000,
            appVersion = "0.2.0",
            visibleScore = 10,
            internalSum = 58,
            theoreticalMaximum = 602,
            findings = ids.map { id ->
                StoredFinding(
                    id = id,
                    severity = Severity.OK,
                    confidence = Confidence.HIGH,
                    exposure = Exposure.LOW,
                    points = 0,
                    readValue = "valor-$id",
                )
            },
        )
        val text = ScanReportText.render(ScanReport.fromHistory(record))
        assertEquals(11, Regex("(?m)^Id: ").findAll(text).count())
        assertTrue(text.contains("Puntuación visible: 10 de 100"))
        assertTrue(text.contains("Máximo teórico: 602"))
        assertTrue(text.contains("Evidencia: valor-${CheckId.SECURE_LOCK}"))
        assertTrue(text.contains(ScanReport.DISCLAIMER))
    }
}
