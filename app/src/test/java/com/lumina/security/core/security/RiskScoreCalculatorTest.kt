package com.lumina.security.core.security

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.rules.SecurityRules
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class RiskScoreCalculatorTest {
    @Test
    fun zeroFindingsScoreZero() {
        val score = RiskScoreCalculator.calculate(emptyList())
        assertEquals(0, score.score)
        assertEquals(0, score.uncappedSum)
        assertTrue(score.contributions.isEmpty())
    }

    @Test
    fun okFindingsAddNothing() {
        val score = RiskScoreCalculator.calculate(
            listOf(
                sample("a", Severity.OK, Confidence.HIGH, Exposure.HIGH),
                sample("b", Severity.OK, Confidence.LOW, Exposure.MEDIUM),
            ),
        )
        assertEquals(0, score.score)
        assertEquals(0, score.contributions.sumOf { it.points })
    }

    @Test
    fun oneCriticalFindingIsAuditableAndBelowTheCap() {
        val score = RiskScoreCalculator.calculate(
            listOf(sample("lock", Severity.HIGH, Confidence.HIGH, Exposure.HIGH)),
        )
        val part = score.contributions.single()
        assertEquals(28, part.impact)
        assertEquals(3, part.exposure)
        assertEquals(100, part.confidencePercent)
        assertEquals(84, part.points)
        assertEquals(84, score.uncappedSum)
        assertEquals(ScorePolicy.visibleScore(84, score.theoreticalMaximum), score.score)
        assertEquals("${score.score} de 100", score.shownLabel())
        assertNotEquals(100, score.score)
    }

    @Test
    fun severalMediumFindingsReachTheCapAndKeepTheRawSum() {
        val score = RiskScoreCalculator.calculate(
            listOf(
                sample("m1", Severity.MEDIUM, Confidence.HIGH, Exposure.MEDIUM),
                sample("m2", Severity.MEDIUM, Confidence.HIGH, Exposure.MEDIUM),
                sample("m3", Severity.MEDIUM, Confidence.HIGH, Exposure.MEDIUM),
            ),
        )
        assertEquals(listOf(44, 44, 44), score.contributions.map { it.points })
        assertEquals(132, score.uncappedSum)
        assertEquals(ScorePolicy.visibleScore(132, score.theoreticalMaximum), score.score)
        assertEquals("${score.score} de 100", score.shownLabel())
        assertNotEquals(100, score.score)
    }

    @Test
    fun confidenceChangesPointsForTheSameSeverityAndExposure() {
        val high = RiskScoreCalculator.calculate(
            listOf(sample("x", Severity.MEDIUM, Confidence.HIGH, Exposure.MEDIUM)),
        )
        val medium = RiskScoreCalculator.calculate(
            listOf(sample("x", Severity.MEDIUM, Confidence.MEDIUM, Exposure.MEDIUM)),
        )
        val low = RiskScoreCalculator.calculate(
            listOf(sample("x", Severity.MEDIUM, Confidence.LOW, Exposure.MEDIUM)),
        )
        assertEquals(44, high.uncappedSum)
        assertEquals(30, medium.uncappedSum)
        assertEquals(17, low.uncappedSum)
        assertEquals(ScorePolicy.visibleScore(44, high.theoreticalMaximum), high.score)
        assertEquals(ScorePolicy.visibleScore(30, medium.theoreticalMaximum), medium.score)
        assertEquals(ScorePolicy.visibleScore(17, low.theoreticalMaximum), low.score)
    }

    @Test
    fun mixedSeverityAndConfidenceStayDeterministic() {
        val findings = listOf(
            sample("patch", Severity.HIGH, Confidence.LOW, Exposure.HIGH),
            sample("adb", Severity.MEDIUM, Confidence.HIGH, Exposure.MEDIUM),
            sample("note", Severity.INFO, Confidence.HIGH, Exposure.LOW),
        )
        val forward = RiskScoreCalculator.calculate(findings)
        val reversed = RiskScoreCalculator.calculate(findings.reversed())
        assertEquals(forward, reversed)
        assertEquals(listOf("adb", "note", "patch"), forward.contributions.map { it.findingId })
        assertEquals(33, forward.pointsFor("patch"))
        assertEquals(44, forward.pointsFor("adb"))
        assertEquals(4, forward.pointsFor("note"))
        assertEquals(81, forward.uncappedSum)
        assertEquals(ScorePolicy.visibleScore(81, forward.theoreticalMaximum), forward.score)
    }

    @Test
    fun lowConfidenceCriticalScoresLessThanHighConfidence() {
        val unsure = RiskScoreCalculator.calculate(
            listOf(sample("lock", Severity.HIGH, Confidence.LOW, Exposure.HIGH)),
        )
        val sure = RiskScoreCalculator.calculate(
            listOf(sample("lock", Severity.HIGH, Confidence.HIGH, Exposure.HIGH)),
        )
        assertEquals(33, unsure.uncappedSum)
        assertEquals(ScorePolicy.visibleScore(33, unsure.theoreticalMaximum), unsure.score)
        assertEquals(ScorePolicy.visibleScore(84, sure.theoreticalMaximum), sure.score)
        assertTrue(unsure.score < sure.score)
    }

    @Test
    fun highSeverityWithLowConfidenceCanOutweighLowSeverityWithHighConfidence() {
        val serious = RiskScoreCalculator.calculate(
            listOf(sample("serious", Severity.HIGH, Confidence.LOW, Exposure.HIGH)),
        )
        val mild = RiskScoreCalculator.calculate(
            listOf(sample("mild", Severity.LOW, Confidence.HIGH, Exposure.LOW)),
        )
        assertEquals(33, serious.uncappedSum)
        assertEquals(12, mild.uncappedSum)
        assertTrue(serious.uncappedSum > mild.uncappedSum)
        assertTrue(serious.score > mild.score)
    }

    @Test
    fun addingAFindingNeverLowersTheScore() {
        val steps = listOf(
            sample("a", Severity.OK, Confidence.HIGH, Exposure.HIGH),
            sample("b", Severity.INFO, Confidence.HIGH, Exposure.LOW),
            sample("c", Severity.LOW, Confidence.HIGH, Exposure.LOW),
            sample("d", Severity.MEDIUM, Confidence.HIGH, Exposure.MEDIUM),
            sample("e", Severity.HIGH, Confidence.LOW, Exposure.HIGH),
            sample("f", Severity.HIGH, Confidence.HIGH, Exposure.HIGH),
        )
        var seen = emptyList<Finding>()
        var previous = 0
        steps.forEach { finding ->
            seen = seen + finding
            val score = RiskScoreCalculator.calculate(seen).score
            assertTrue("de $previous a $score", score >= previous)
            previous = score
        }
    }

    @Test
    fun halfUpTermIsHalfTheMaximumNotAFixedConstant() {
        // Máximo distinto de 452. Un +226 fijo daría 52 y 32, no 50 y 10.
        assertEquals(50, ScorePolicy.visibleScore(50, 100))
        assertEquals(10, ScorePolicy.visibleScore(1, 10))
        val max = SecurityRules.theoreticalMaximum
        assertEquals((154 * 100 + max / 2) / max, ScorePolicy.visibleScore(154, max))
    }

    @Test
    fun scoreAboveTheTheoreticalMaximumIsNotClamped() {
        val over = SecurityRules.defaults.map {
            sample(it.id, it.worstSeverity, Confidence.HIGH, it.maxExposure)
        } + sample("extra", Severity.HIGH, Confidence.HIGH, Exposure.HIGH)
        val score = RiskScoreCalculator.calculate(over)
        assertTrue(score.uncappedSum > score.theoreticalMaximum)
        assertTrue(score.score > ScorePolicy.MAX_SCORE)
        assertTrue(score.shownLabel().contains("por encima del máximo teórico"))
    }
}

private fun sample(
    id: String,
    severity: Severity,
    confidence: Confidence,
    exposure: Exposure,
) = Finding(
    id = id,
    title = id,
    severity = severity,
    confidence = confidence,
    exposure = exposure,
    evidence = "evidencia",
    explanation = "explicacion",
    remediation = "correccion",
    limitations = "limitaciones",
)
