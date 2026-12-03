package com.lumina.security.core.security

import com.lumina.security.core.model.Finding
import com.lumina.security.core.rules.SecurityRule
import com.lumina.security.core.rules.SecurityRules
import com.lumina.security.core.rules.ceiling

data class ScoreContribution(
    val findingId: String,
    val impact: Int,
    val exposure: Int,
    val confidencePercent: Int,
    val points: Int,
)

data class RiskScore(
    val score: Int,
    val uncappedSum: Int,
    val theoreticalMaximum: Int,
    val contributions: List<ScoreContribution>,
) {
    fun pointsFor(findingId: String): Int =
        contributions.firstOrNull { it.findingId == findingId }?.points ?: 0

    fun shownLabel(): String = if (score > ScorePolicy.MAX_SCORE) {
        "$score de ${ScorePolicy.MAX_SCORE}, por encima del máximo teórico"
    } else {
        "$score de ${ScorePolicy.MAX_SCORE}"
    }

    fun internalSumLabel(): String = "Suma interna $uncappedSum de $theoreticalMaximum."

    companion object {
        val EMPTY = RiskScore(
            score = 0,
            uncappedSum = 0,
            theoreticalMaximum = SecurityRules.theoreticalMaximum,
            contributions = emptyList(),
        )
    }
}

object RiskScoreCalculator {
    fun calculate(
        findings: List<Finding>,
        rules: List<SecurityRule> = SecurityRules.defaults,
    ): RiskScore {
        val maximum = rules.sumOf { it.ceiling().points() }
        val contributions = findings
            .map { finding ->
                val impact = ScorePolicy.impact(finding.severity)
                val exposure = ScorePolicy.exposureWeight(finding.exposure)
                val confidencePercent = ScorePolicy.confidencePercent(finding.confidence)
                ScoreContribution(
                    findingId = finding.id,
                    impact = impact,
                    exposure = exposure,
                    confidencePercent = confidencePercent,
                    points = impact * exposure * confidencePercent / 100,
                )
            }
            .sortedBy { it.findingId }
        val uncappedSum = contributions.sumOf { it.points }
        return RiskScore(
            score = ScorePolicy.visibleScore(uncappedSum, maximum),
            uncappedSum = uncappedSum,
            theoreticalMaximum = maximum,
            contributions = contributions,
        )
    }
}
