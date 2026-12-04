package com.lumina.security.feature.findings

import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.displayName
import com.lumina.security.core.report.FindingSpeechBuilder
import com.lumina.security.core.report.PrivacyHeadline
import com.lumina.security.core.report.SettingsTargets
import com.lumina.security.core.security.ProductLimits
import com.lumina.security.core.security.RiskScore
import com.lumina.security.core.security.ScorePolicy
import com.lumina.security.core.security.label

data class AttentionCard(
    val id: String,
    val status: String,
    val title: String,
    val found: String,
    val why: String,
    val action: String,
    val fixLabel: String?,
) {
    fun visibleText(): String = listOf(status, title, found, why, action).joinToString("\n")
}

data class TechnicalLine(
    val label: String,
    val value: String,
)

data class FindingsReading(
    val headline: String,
    val scoreLabel: String,
    val bandLabel: String,
    val scoreSentence: String,
    val cards: List<AttentionCard>,
) {
    fun primaryText(): String = "$headline\n$scoreLabel\n$bandLabel\n$scoreSentence"

    fun levelTwoText(): String = cards.joinToString("\n") { it.visibleText() }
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

    fun scoreSentence(count: Int): String =
        "Depende de $count ajustes del teléfono. 100 sería que todos estén en su peor estado."

    fun read(findings: List<Finding>, score: RiskScore): FindingsReading {
        val band = ScorePolicy.scoreBand(score.score)
        val cards = findings
            .sortedWith(compareBy<Finding> { statusRank(FindingSpeechBuilder.statusOf(it)) }.thenBy { it.title })
            .map { finding ->
                val speech = FindingSpeechBuilder.of(finding)
                AttentionCard(
                    id = finding.id,
                    status = speech.status.label,
                    title = finding.title,
                    found = speech.found,
                    why = speech.why,
                    action = speech.action,
                    fixLabel = SettingsTargets.forId(finding.id)?.label,
                )
            }
        return FindingsReading(
            headline = PrivacyHeadline.fromFindings(findings),
            scoreLabel = score.shownLabel(),
            bandLabel = band.label(),
            scoreSentence = scoreSentence(findings.size),
            cards = cards,
        )
    }

    private fun statusRank(status: com.lumina.security.core.report.FindingStatus): Int = when (status) {
        com.lumina.security.core.report.FindingStatus.ATTENTION -> 0
        com.lumina.security.core.report.FindingStatus.UNREAD -> 1
        com.lumina.security.core.report.FindingStatus.REVIEW -> 2
        com.lumina.security.core.report.FindingStatus.CLEAR -> 3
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

}
