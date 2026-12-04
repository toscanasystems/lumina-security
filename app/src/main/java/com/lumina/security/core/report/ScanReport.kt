package com.lumina.security.core.report

import com.lumina.security.core.history.ScanRecord
import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.displayName
import com.lumina.security.core.rules.SecurityRules
import com.lumina.security.core.security.RiskScore
import com.lumina.security.core.security.ScorePolicy
import java.time.Instant
import java.time.ZoneOffset

/**
 * Informe de un análisis que sigue en memoria.
 * No lee el historial cifrado y no añade rutas ni identificadores del teléfono.
 */
data class ScanReport(
    val recordedAtEpochMillis: Long,
    val appVersion: String,
    val visibleScore: Int,
    val internalSum: Int,
    val theoreticalMaximum: Int,
    val headline: String,
    val privacy: List<Finding>,
    val deviceHealth: List<Finding>,
) {
    fun dateLabel(): String =
        Instant.ofEpochMilli(recordedAtEpochMillis).atZone(ZoneOffset.UTC).toLocalDate().toString()

    fun entries(): List<Finding> = privacy + deviceHealth

    companion object {
        const val DISCLAIMER =
            "Lúmina no confirma infecciones ni detecta Pegasus. No sustituye una revisión profesional del dispositivo."

        const val LOCAL_NOTE =
            "Este archivo se generó en el teléfono. Lúmina no lo envía a ningún servidor."

        const val MISSING_READ_VALUE =
            "Análisis guardado sin evidencia. Vuelve a analizar para incluir el valor leído."

        fun from(
            findings: List<Finding>,
            score: RiskScore,
            recordedAtEpochMillis: Long,
            appVersion: String,
        ): ScanReport {
            val order = SecurityRules.defaults.map { it.id }
            fun sortLayer(layer: List<Finding>): List<Finding> = layer.sortedBy { finding ->
                val index = order.indexOf(finding.id)
                if (index < 0) order.size else index
            }
            return ScanReport(
                recordedAtEpochMillis = recordedAtEpochMillis,
                appVersion = appVersion,
                visibleScore = score.score,
                internalSum = score.uncappedSum,
                theoreticalMaximum = score.theoreticalMaximum,
                headline = PrivacyHeadline.fromFindings(findings),
                privacy = sortLayer(findings.filter { it.id.startsWith("privacy.") }),
                deviceHealth = sortLayer(findings.filter { !it.id.startsWith("privacy.") }),
            )
        }

        fun fromHistory(record: ScanRecord): ScanReport {
            val findings = record.findings.map { stored ->
                val read = stored.readValue
                Finding(
                    id = stored.id,
                    title = titleFor(stored.id),
                    severity = stored.severity,
                    confidence = stored.confidence,
                    exposure = stored.exposure,
                    evidence = read ?: MISSING_READ_VALUE,
                    explanation = if (read == null) {
                        MISSING_READ_VALUE
                    } else {
                        "El historial conservó el valor leído. La explicación de la pantalla no se guarda."
                    },
                    remediation = if (read == null) {
                        MISSING_READ_VALUE
                    } else {
                        "La corrección no se guarda en el historial."
                    },
                    limitations = "",
                )
            }
            return from(
                findings = findings,
                score = RiskScore(
                    score = record.visibleScore,
                    uncappedSum = record.internalSum,
                    theoreticalMaximum = record.theoreticalMaximum,
                    contributions = emptyList(),
                ),
                recordedAtEpochMillis = record.recordedAtEpochMillis,
                appVersion = record.appVersion,
            )
        }

        private fun titleFor(id: String): String = when (id) {
            CheckId.NOTIFICATION_LISTENERS -> "Lectura de notificaciones"
            CheckId.DEVICE_ADMINS -> "Administradores del dispositivo"
            CheckId.ANDROID_VERSION -> "Versión de Android"
            CheckId.SECURITY_PATCH -> "Nivel del parche de seguridad"
            CheckId.SECURE_LOCK -> "Bloqueo seguro del dispositivo"
            CheckId.DEVELOPER_OPTIONS -> "Opciones de desarrollador"
            CheckId.ADB_DEBUGGING -> "Depuración ADB"
            CheckId.VPN -> "VPN activa"
            CheckId.USER_CERTIFICATES -> "Certificados de usuario"
            CheckId.VPN_WITH_USER_CERTIFICATE -> "VPN con certificado de usuario"
            CheckId.ACCESSIBILITY_SERVICES -> "Servicios de accesibilidad"
            CheckId.DEVELOPER_WIRELESS_DEBUG -> "Desarrollador y depuración inalámbrica"
            else -> id
        }
    }
}

enum class ReportFormat {
    TEXT,
    MARKDOWN,
    PDF,
}

object ScanReportText {
    fun render(report: ScanReport): String = buildString {
        appendLine("Lúmina")
        appendLine("Informe de un análisis local")
        appendLine()
        appendHeader(report)
        appendLine()
        appendLine(ScanReport.DISCLAIMER)
        appendLine()
        appendLine(ScanReport.LOCAL_NOTE)
        appendLine()
        appendLayer("Quién puede verte", report.privacy)
        appendLayer("Salud del dispositivo", report.deviceHealth)
    }

    private fun StringBuilder.appendHeader(report: ScanReport) {
        appendLine("Fecha (UTC): ${report.dateLabel()}")
        appendLine("Versión de la app: ${report.appVersion}")
        appendLine(report.headline)
        appendLine()
        appendLine("Puntuación visible: ${report.visibleScore} de ${ScorePolicy.MAX_SCORE}")
        appendLine("Suma interna: ${report.internalSum}")
        appendLine("Máximo teórico: ${report.theoreticalMaximum}")
    }

    private fun StringBuilder.appendLayer(title: String, findings: List<Finding>) {
        if (findings.isEmpty()) return
        appendLine(title)
        appendLine()
        findings.forEach { finding -> appendFinding(finding) }
    }

    private fun StringBuilder.appendFinding(finding: Finding) {
        appendLine(finding.title)
        appendLine("Id: ${finding.id}")
        appendLine("Severidad: ${finding.severity.displayName()}")
        appendLine("Confianza: ${finding.confidence.displayName()}")
        appendLine("Evidencia: ${finding.evidence}")
        appendSpeech(finding, markdown = false)
        appendLine("Explicación: ${finding.explanation}")
        appendLine("Corrección: ${finding.remediation}")
        appendLine()
    }
}

object ScanReportMarkdown {
    fun render(report: ScanReport): String = buildString {
        appendLine("# Lúmina")
        appendLine()
        appendLine("Informe de un análisis local")
        appendLine()
        appendLine("- Fecha (UTC): ${report.dateLabel()}")
        appendLine("- Versión de la app: ${report.appVersion}")
        appendLine()
        appendLine(report.headline)
        appendLine()
        appendLine("- Puntuación visible: ${report.visibleScore} de ${ScorePolicy.MAX_SCORE}")
        appendLine("- Suma interna: ${report.internalSum}")
        appendLine("- Máximo teórico: ${report.theoreticalMaximum}")
        appendLine()
        appendLine(ScanReport.DISCLAIMER)
        appendLine()
        appendLine(ScanReport.LOCAL_NOTE)
        appendLine()
        appendLayer("Quién puede verte", report.privacy)
        appendLayer("Salud del dispositivo", report.deviceHealth)
    }

    private fun StringBuilder.appendLayer(title: String, findings: List<Finding>) {
        if (findings.isEmpty()) return
        appendLine("## $title")
        appendLine()
        findings.forEach { finding ->
            appendLine("### ${finding.title}")
            appendLine()
            appendLine("- Id: ${finding.id}")
            appendLine("- Severidad: ${finding.severity.displayName()}")
            appendLine("- Confianza: ${finding.confidence.displayName()}")
            appendLine("- Evidencia: ${finding.evidence}")
            appendSpeech(finding, markdown = true)
            appendLine("- Explicación: ${finding.explanation}")
            appendLine("- Corrección: ${finding.remediation}")
            appendLine()
        }
    }
}

private fun StringBuilder.appendSpeech(finding: Finding, markdown: Boolean) {
    val speech = FindingSpeechBuilder.of(finding)
    val mark = if (markdown) "- " else ""
    appendLine("${mark}Qué se leyó: ${speech.found}")
    appendLine("${mark}Por qué importa: ${speech.why}")
    appendLine("${mark}Qué hacer: ${speech.action}")
}
