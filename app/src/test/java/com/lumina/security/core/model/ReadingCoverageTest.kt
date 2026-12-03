package com.lumina.security.core.model

import com.lumina.security.core.security.ScoreBand
import com.lumina.security.core.security.ScorePolicy
import com.lumina.security.core.security.label
import com.lumina.security.domain.HistoryFailure
import com.lumina.security.domain.historySaveNote
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ReadingCoverageTest {
    @Test
    fun lowConfidenceIsUnreadEvenWhenSeverityIsHigh() {
        val coverage = listOf(
            finding(Severity.OK, Confidence.HIGH),
            finding(Severity.INFO, Confidence.HIGH),
            finding(Severity.MEDIUM, Confidence.HIGH),
            finding(Severity.HIGH, Confidence.LOW),
        ).readingCoverage()
        assertEquals(2, coverage.ok)
        assertEquals(1, coverage.attention)
        assertEquals(1, coverage.unread)
    }

    @Test
    fun scoreBandsKeepAVisibleName() {
        assertEquals(ScoreBand.LOW, ScorePolicy.scoreBand(31))
        assertEquals(ScoreBand.MIDDLE, ScorePolicy.scoreBand(34))
        assertEquals(ScoreBand.HIGH, ScorePolicy.scoreBand(67))
        assertEquals("Banda baja", ScoreBand.LOW.label())
    }

    @Test
    fun informationalFindingsHaveTheirOwnSection() {
        assertEquals("Informativos", Severity.INFO.listSectionTitle())
        assertEquals(
            "Conviene ver el dato. Por sí solo no es un ajuste que haya que cambiar, y su aporte es pequeño.",
            Severity.INFO.listSectionNote(),
        )
        assertEquals("Alto", Severity.HIGH.listSectionTitle())
        assertEquals("Sin hallazgo", Severity.OK.listSectionTitle())
        assertEquals(null, Severity.HIGH.listSectionNote())
        assertEquals(null, Severity.OK.listSectionNote())
    }

    @Test
    fun eachHistoryFailureHasItsOwnSentence() {
        val notes = HistoryFailure.entries.map { historySaveNote(it) }
        assertEquals(notes.toSet().size, notes.size)
        assertTrue(historySaveNote(HistoryFailure.KEY_UNAVAILABLE).contains("Keystore"))
        assertTrue(historySaveNote(HistoryFailure.ENCRYPT).contains("cifrado"))
        assertTrue(historySaveNote(HistoryFailure.WRITE).contains("escritura"))
        assertTrue(historySaveNote(HistoryFailure.SERIALIZE).contains("preparar"))
    }
}

private fun finding(severity: Severity, confidence: Confidence) = Finding(
    id = "$severity-$confidence",
    title = "t",
    severity = severity,
    confidence = confidence,
    exposure = Exposure.LOW,
    evidence = "e",
    explanation = "x",
    remediation = "r",
    limitations = "l",
)
