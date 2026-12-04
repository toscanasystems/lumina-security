package com.lumina.security.feature.findings

import com.lumina.security.core.model.needsAttention
import com.lumina.security.core.report.ScanReport
import com.lumina.security.core.rules.SecurityRules
import com.lumina.security.core.rules.worstSnapshot
import com.lumina.security.core.security.RiskScoreCalculator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class FindingsCopyTest {
    private val findings = SecurityRules.defaults.map { it.evaluate(worstSnapshot()) }
    private val score = RiskScoreCalculator.calculate(findings)
    private val reading = FindingsCopy.read(findings, score)

    @Test
    fun thePrimaryScreenOmitsTheFormulaAndExposure() {
        val primary = reading.primaryText()
        assertFalse(primary.contains(FindingsCopy.FORMULA))
        assertFalse(primary.contains("×"))
        assertFalse(primary.contains("exposición", ignoreCase = true))
        assertFalse(primary.contains("suma interna", ignoreCase = true))
        assertFalse(primary.contains("aporte", ignoreCase = true))
        assertFalse(primary.contains("techo", ignoreCase = true))
        FindingsCopy.methodNotes(score).forEach { note ->
            assertFalse(primary.contains(note))
        }
    }

    @Test
    fun levelTwoOmitsCheckIds() {
        val levelTwo = reading.levelTwoText()
        assertTrue(reading.attention.isNotEmpty())
        findings.filter { it.needsAttention() }.forEach { finding ->
            assertFalse(levelTwo.contains(finding.id))
        }
        assertFalse(levelTwo.contains("exposición", ignoreCase = true))
        assertFalse(levelTwo.contains("Identificador"))
        reading.attention.forEach { card ->
            val lines = card.visibleText().lines()
            assertEquals(3, lines.size)
            assertTrue(lines[1].endsWith(".") || lines[1].endsWith("!") || lines[1].endsWith("?"))
            assertTrue(lines[2].endsWith(".") || lines[2].endsWith("!") || lines[2].endsWith("?"))
        }
    }

    @Test
    fun technicalDetailShowsTheIdWhenRequested() {
        val finding = findings.first { it.needsAttention() }
        val technical = FindingsCopy.technicalText(finding, score)
        assertTrue(technical.contains("Identificador: ${finding.id}"))
        assertTrue(technical.contains("Exposición:"))
        assertTrue(technical.contains("×"))
    }

    @Test
    fun theHeadlineMatchesTheReport() {
        val report = ScanReport.from(
            findings = findings,
            score = score,
            recordedAtEpochMillis = 1_700_000_000_000,
            appVersion = "0.5.0",
        )
        assertEquals(
            "1 aplicación puede leer tus notificaciones. 1 puede administrar el teléfono.",
            reading.headline,
        )
        assertEquals(report.headline, reading.headline)
    }
}
