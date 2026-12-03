package com.lumina.security.core.history

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.RiskScore
import java.time.Instant
import java.time.ZoneOffset

/**
 * Registro comparable de un hallazgo.
 * [readValue] es el valor leído, sin nombres de paquete. Null en un registro anterior a ese campo.
 */
data class StoredFinding(
    val id: String,
    val severity: Severity,
    val confidence: Confidence,
    val exposure: Exposure,
    val points: Int,
    val readValue: String? = null,
)

data class ScanRecord(
    val recordedAtEpochMillis: Long,
    val appVersion: String,
    val visibleScore: Int,
    val internalSum: Int,
    val theoreticalMaximum: Int,
    val findings: List<StoredFinding>,
) {
    fun dateLabel(): String =
        Instant.ofEpochMilli(recordedAtEpochMillis).atZone(ZoneOffset.UTC).toLocalDate().toString()

    companion object {
        fun from(
            findings: List<Finding>,
            score: RiskScore,
            recordedAtEpochMillis: Long,
            appVersion: String,
        ) = ScanRecord(
            recordedAtEpochMillis = recordedAtEpochMillis,
            appVersion = appVersion,
            visibleScore = score.score,
            internalSum = score.uncappedSum,
            theoreticalMaximum = score.theoreticalMaximum,
            findings = findings.map { finding ->
                StoredFinding(
                    id = finding.id,
                    severity = finding.severity,
                    confidence = finding.confidence,
                    exposure = finding.exposure,
                    points = score.pointsFor(finding.id),
                    readValue = HistoryReadValue.from(finding),
                )
            }.sortedBy { it.id },
        )
    }
}
