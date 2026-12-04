package com.lumina.security.core.rules

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.RiskScoreCalculator
import com.lumina.security.core.security.ScorePolicy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RuleScoreContractTest {
    @Test
    fun ceilingComesFromTheRuleDeclaration() {
        val fromRules = SecurityRules.defaults.sumOf { it.ceiling().points() }
        assertEquals(fromRules, SecurityRules.theoreticalMaximum)
        val deviceHealth = SecurityRules.defaults
            .filter { !it.id.startsWith("privacy.") }
            .sumOf { it.ceiling().points() }
        assertTrue(SecurityRules.theoreticalMaximum > deviceHealth)
        assertEquals(12, SecurityRules.defaults.size)
        assertEquals(SecurityRules.defaults.size, SecurityRules.defaults.map { it.id }.distinct().size)
    }

    @Test
    fun currentRulesStayAtTheirDeclaredMaximum() {
        listOf(testSnapshot(), worstSnapshot()).forEach { snapshot ->
            SecurityRules.defaults.forEach { rule ->
                val finding = rule.evaluate(snapshot)
                assertEquals(rule.id, finding.id)
                assertEquals(rule.maxExposure, finding.exposure)
                assertTrue(ScorePolicy.impact(finding.severity) <= ScorePolicy.impact(rule.worstSeverity))
            }
        }
        SecurityRules.defaults.forEach { rule ->
            assertEquals(rule.worstSeverity, rule.evaluate(worstSnapshot()).severity)
        }
    }

    @Test
    fun aRuleMayLowerExposureFromWhatItObserved() {
        val quiet = observedRule(Exposure.LOW)
        val loud = observedRule(Exposure.HIGH)
        val quietScore = RiskScoreCalculator.calculate(
            listOf(quiet.evaluate(testSnapshot())),
            listOf(quiet),
        )
        val loudScore = RiskScoreCalculator.calculate(
            listOf(loud.evaluate(testSnapshot())),
            listOf(loud),
        )
        assertEquals(66, quiet.ceiling().points())
        assertEquals(66, quietScore.theoreticalMaximum)
        assertEquals(66, loudScore.theoreticalMaximum)
        assertEquals(22, quietScore.uncappedSum)
        assertEquals(66, loudScore.uncappedSum)
        assertEquals(33, quietScore.score)
        assertEquals(100, loudScore.score)
        assertTrue(quietScore.score < loudScore.score)
    }

    @Test
    fun exposureAboveTheDeclarationPushesTheScorePastOneHundred() {
        val rule = observedRule(observed = Exposure.HIGH, maximum = Exposure.LOW, worst = Severity.LOW)
        val score = RiskScoreCalculator.calculate(
            listOf(rule.evaluate(testSnapshot())),
            listOf(rule),
        )
        assertEquals(12, score.theoreticalMaximum)
        assertEquals(36, score.uncappedSum)
        assertTrue(score.score > ScorePolicy.MAX_SCORE)
        assertNotEquals(100, score.score)
    }
}

private fun observedRule(
    observed: Exposure,
    maximum: Exposure = Exposure.HIGH,
    worst: Severity = Severity.MEDIUM,
) = object : SecurityRule {
    override val id = "probe.observed_exposure"
    override val worstSeverity = worst
    override val maxExposure = maximum
    override fun evaluate(snapshot: DeviceSnapshot) = Finding(
        id = id,
        title = "Sonda de exposición",
        severity = worst,
        confidence = Confidence.HIGH,
        exposure = observed,
        evidence = "sonda",
        explanation = "sonda",
        remediation = "sonda",
        limitations = "No es una comprobación del teléfono.",
    )
}
