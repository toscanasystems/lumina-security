package com.lumina.security.core.report

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.rules.SecurityRules
import com.lumina.security.core.security.RiskScoreCalculator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.time.Instant

class ScanReportTest {
    @Test
    fun twoFindingsAndSevenClearResultsStillListElevenEntries() {
        val report = sample()
        val text = ScanReportText.render(report)
        assertEquals(11, report.entries().size)
        assertEquals(11, Regex("(?m)^Id: ").findAll(text).count())
        assertEquals(7, Regex("(?m)^Severidad: Sin hallazgo$").findAll(text).count())
        assertTrue(text.contains("Id: ${CheckId.NOTIFICATION_LISTENERS}"))
        assertTrue(text.contains("Id: ${CheckId.DEVICE_ADMINS}"))
        assertTrue(text.contains("Id: ${CheckId.DEVELOPER_WIRELESS_DEBUG}"))
        assertTrue(text.contains("Quién puede verte"))
        assertTrue(text.contains("Salud del dispositivo"))
        val markdown = ScanReportMarkdown.render(report)
        assertEquals(11, Regex("(?m)^- Id: ").findAll(markdown).count())
    }

    @Test
    fun headerCarriesScoreAndTheoreticalMaximum() {
        val report = sample()
        val header = ScanReportText.render(report).substringBefore("Quién puede verte")
        assertTrue(header.contains("Fecha (UTC): 2026-12-03"))
        assertTrue(header.contains("Versión de la app: 0.2.0"))
        assertTrue(header.contains("Puntuación visible: ${report.visibleScore} de 100"))
        assertTrue(header.contains("Suma interna: ${report.internalSum}"))
        assertTrue(header.contains("Máximo teórico: ${report.theoreticalMaximum}"))
        assertEquals(SecurityRules.theoreticalMaximum, report.theoreticalMaximum)
    }

    @Test
    fun disclaimerIsInTheReport() {
        val text = ScanReportText.render(sample())
        val markdown = ScanReportMarkdown.render(sample())
        assertTrue(text.contains(ScanReport.DISCLAIMER))
        assertTrue(markdown.contains(ScanReport.DISCLAIMER))
        assertTrue(text.contains("no confirma infecciones"))
        assertTrue(text.contains("Pegasus"))
        assertTrue(text.contains("revisión profesional"))
    }

    @Test
    fun reportOmitsPathsAndDeviceIdentifiers() {
        val text = ScanReportText.render(sample())
        val markdown = ScanReportMarkdown.render(sample())
        val header = text.substringBefore("Quién puede verte")
        assertFalse(header.contains("com.ejemplo.oyente"))
        assertFalse(header.contains("com.ejemplo.admin"))
        assertTrue(text.contains("Evidencia: Suscriptores: com.ejemplo.oyente."))
        listOf(text, markdown, header).forEach { body ->
            assertFalse(body.contains("/data/"))
            assertFalse(body.contains("/storage/"))
            assertFalse(body.contains("/system/"))
            assertFalse(body.contains("scan-history"))
            assertFalse(body.contains("content://"))
            assertFalse(body.contains("file://"))
            assertFalse(body.contains("ANDROID_ID"))
            assertFalse(body.contains("imei", ignoreCase = true))
            assertFalse(body.contains("serial", ignoreCase = true))
        }
    }

    private fun sample(): ScanReport {
        val findings = listOf(
            entry(
                CheckId.NOTIFICATION_LISTENERS,
                "Lectura de notificaciones",
                Severity.MEDIUM,
                "Suscriptores: com.ejemplo.oyente.",
                "Una app con este acceso puede leer mensajes y códigos de verificación.",
                "Revisa en los ajustes qué aplicación puede leer notificaciones.",
            ),
            entry(
                CheckId.DEVICE_ADMINS,
                "Administradores del dispositivo",
                Severity.HIGH,
                "Administradores: com.ejemplo.admin (no es de sistema).",
                "Un administrador puede bloquear el teléfono y borrar sus datos.",
                "Abre la pantalla de administradores y quita el que no reconozcas.",
            ),
            entry(CheckId.ANDROID_VERSION, "Versión de Android", Severity.OK),
            entry(CheckId.SECURITY_PATCH, "Nivel del parche de seguridad", Severity.OK),
            entry(CheckId.SECURE_LOCK, "Bloqueo seguro del dispositivo", Severity.OK),
            entry(CheckId.DEVELOPER_OPTIONS, "Opciones de desarrollador", Severity.OK),
            entry(CheckId.ADB_DEBUGGING, "Depuración ADB", Severity.OK),
            entry(CheckId.VPN, "VPN activa", Severity.INFO, evidence = "La red activa no se pudo clasificar."),
            entry(CheckId.USER_CERTIFICATES, "Certificados de usuario", Severity.OK),
            entry(CheckId.ACCESSIBILITY_SERVICES, "Servicios de accesibilidad", Severity.INFO),
            entry(CheckId.DEVELOPER_WIRELESS_DEBUG, "Desarrollador y depuración inalámbrica", Severity.OK),
        )
        val score = RiskScoreCalculator.calculate(findings)
        return ScanReport.from(
            findings = findings,
            score = score,
            recordedAtEpochMillis = Instant.parse("2026-12-03T15:00:00Z").toEpochMilli(),
            appVersion = "0.2.0",
        )
    }

    private fun entry(
        id: String,
        title: String,
        severity: Severity,
        evidence: String = "Lectura local, sin ruta.",
        explanation: String = "La comprobación miró el ajuste que le corresponde.",
        remediation: String = "No hace falta cambiar este ajuste por este resultado.",
    ) = Finding(
        id = id,
        title = title,
        severity = severity,
        confidence = Confidence.HIGH,
        exposure = Exposure.LOW,
        evidence = evidence,
        explanation = explanation,
        remediation = remediation,
        limitations = "Esta comprobación no confirma una infección.",
    )
}
