package com.lumina.security.feature.findings

import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.model.displayName
import com.lumina.security.core.model.needsAttention
import com.lumina.security.core.report.PrivacyHeadline
import com.lumina.security.core.security.ProductLimits
import com.lumina.security.core.security.RiskScore
import com.lumina.security.core.security.ScorePolicy
import com.lumina.security.core.security.label

data class AttentionCard(
    val id: String,
    val title: String,
    val why: String,
    val action: String,
) {
    fun visibleText(): String = "$title\n$why\n$action"
}

data class TechnicalLine(
    val label: String,
    val value: String,
)

data class FindingsReading(
    val headline: String,
    val scoreLabel: String,
    val bandLabel: String,
    val attention: List<AttentionCard>,
) {
    fun primaryText(): String = "$headline\n$scoreLabel\n$bandLabel"

    fun levelTwoText(): String = attention.joinToString("\n") { it.visibleText() }
}

object FindingsCopy {
    const val FORMULA =
        "Puntos = impacto × exposición × confianza % / 100. " +
            "Visible = (suma interna × 100 + máximo / 2) / máximo."

    const val EMPTY_ATTENTION = "Ninguna comprobación pidió atención."

    const val DETAIL_BUTTON = "Ver detalle técnico"

    const val ANALYSIS_SECTION = "Detalle del análisis"

    const val SCALE_ERROR =
        "El cálculo superó el máximo teórico. Eso es un error de la escala, no una lectura del teléfono."

    fun read(findings: List<Finding>, score: RiskScore): FindingsReading {
        val band = ScorePolicy.scoreBand(score.score)
        val attention = findings
            .filter { it.needsAttention() }
            .sortedWith(compareBy<Finding> { severityRank(it.severity) }.thenBy { it.title })
            .map { finding ->
                AttentionCard(
                    id = finding.id,
                    title = finding.title,
                    why = firstSentence(finding.explanation),
                    action = firstSentence(finding.remediation),
                )
            }
        return FindingsReading(
            headline = PrivacyHeadline.fromFindings(findings),
            scoreLabel = score.shownLabel(),
            bandLabel = band.label(),
            attention = attention,
        )
    }

    fun methodNotes(score: RiskScore): List<String> {
        val notes = mutableListOf(
            ProductLimits.SCORE_NOTE,
            FORMULA,
            score.internalSumLabel(),
            "El número y la banda van escritos. El color no es el único dato.",
            ProductLimits.VPN_ACTIVE_NETWORK_LIMIT,
        )
        if (score.score > ScorePolicy.MAX_SCORE) notes += SCALE_ERROR
        return notes
    }

    fun technicalLines(finding: Finding, score: RiskScore): List<TechnicalLine> {
        val contribution = score.contributions.firstOrNull { it.findingId == finding.id }
        val formula = if (contribution == null) {
            "Este hallazgo no entró en la suma."
        } else {
            "${contribution.impact} × ${contribution.exposure} × ${contribution.confidencePercent} % = ${contribution.points}."
        }
        return listOf(
            TechnicalLine("Identificador", finding.id),
            TechnicalLine("Severidad", finding.severity.displayName()),
            TechnicalLine("Confianza", finding.confidence.displayName()),
            TechnicalLine("Exposición", finding.exposure.displayName()),
            TechnicalLine("Cálculo", formula),
            TechnicalLine("Evidencia", finding.evidence),
            TechnicalLine("Explicación", finding.explanation),
            TechnicalLine("Corrección", finding.remediation),
            TechnicalLine("Limitaciones", finding.limitations),
        )
    }

    fun technicalText(finding: Finding, score: RiskScore): String =
        technicalLines(finding, score).joinToString("\n") { "${it.label}: ${it.value}" }

    private fun severityRank(severity: Severity): Int = when (severity) {
        Severity.HIGH -> 0
        Severity.MEDIUM -> 1
        Severity.LOW -> 2
        Severity.INFO -> 3
        Severity.OK -> 4
    }
}

fun firstSentence(text: String): String {
    val trimmed = text.trim()
    val end = trimmed.indexOfAny(charArrayOf('.', '!', '?'))
    if (end < 0) return trimmed
    return trimmed.substring(0, end + 1)
}
