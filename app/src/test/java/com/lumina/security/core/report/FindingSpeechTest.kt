package com.lumina.security.core.report

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.rules.SecurityRules
import com.lumina.security.core.rules.testSnapshot
import com.lumina.security.core.rules.worstSnapshot
import com.lumina.security.core.security.RiskScoreCalculator
import com.lumina.security.feature.findings.FindingsCopy
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class FindingSpeechTest {
    @Test
    fun aRealAnalysisCitesTheReadValueAndSkipsTheGenericLine() {
        val snapshots = listOf(testSnapshot(), worstSnapshot(), testSnapshot(developerOptionsEnabled = null))
        val whys = SecurityRules.defaults.map { FindingSpeechBuilder.why(it.id) }
        assertEquals(whys.size, whys.toSet().size)
        snapshots.forEach { snapshot ->
            SecurityRules.defaults.map { it.evaluate(snapshot) }.forEach { finding ->
                val speech = FindingSpeechBuilder.of(finding)
                val visible = speech.screenText(finding.title)
                assertFalse(visible.contains("Lectura local, sin ruta"))
                assertCites(finding.evidence, speech.found)
                assertNotEquals("Esta comprobación no tiene una explicación propia.", speech.why)
            }
        }
    }

    @Test
    fun anUnreadCheckIsNeverShownAsClear() {
        val finding = SecurityRules.defaults
            .first { it.id == CheckId.DEVELOPER_OPTIONS }
            .evaluate(testSnapshot(developerOptionsEnabled = null))
        assertEquals(Confidence.LOW, finding.confidence)
        val speech = FindingSpeechBuilder.of(finding)
        assertEquals(FindingStatus.UNREAD, speech.status)
        assertEquals("No se pudo leer", speech.status.label)
        assertNotEquals("Sin problema", speech.status.label)
        assertEquals("Opciones de desarrollador: no se pudo leer.", speech.found)
    }

    @Test
    fun theReportRepeatsTheScreenReadingAndTheAction() {
        val findings = SecurityRules.defaults.map { it.evaluate(worstSnapshot()) }
        val score = RiskScoreCalculator.calculate(findings)
        val finding = findings.first { it.id == CheckId.DEVELOPER_OPTIONS }
        val speech = FindingSpeechBuilder.of(finding)
        val card = FindingsCopy.read(findings, score).cards.first { it.id == finding.id }
        assertEquals(speech.found, card.found)
        assertEquals(speech.action, card.action)
        assertEquals(speech.status.label, card.status)
        val report = ScanReport.from(findings, score, 1_700_000_000_000, "0.6.0")
        val text = ScanReportText.render(report)
        val markdown = ScanReportMarkdown.render(report)
        assertTrue(text.contains("Qué se leyó: ${speech.found}"))
        assertTrue(text.contains("Qué hacer: ${speech.action}"))
        assertTrue(markdown.contains("Qué se leyó: ${speech.found}"))
        assertTrue(markdown.contains("Qué hacer: ${speech.action}"))
        assertEquals("Opciones de desarrollador: activadas.", speech.found)
    }

    private fun assertCites(evidence: String, found: String) {
        val date = Regex("""\d{4}-\d{2}(?:-\d{2})?""").find(evidence)
        if (date != null) {
            assertTrue(found.contains(date.value))
            return
        }
        val api = Regex("""API (\d+)""").find(evidence)
        if (api != null) {
            assertTrue(found.contains("API ${api.groupValues[1]}"))
            return
        }
        if (evidence.contains("= 1")) {
            assertTrue(found.contains("activadas"))
            return
        }
        if (evidence.contains("= 0")) {
            assertTrue(found.contains("desactivadas"))
            return
        }
        if (evidence.contains("= true")) {
            assertTrue(found.contains("activo"))
            return
        }
        if (evidence.contains("= false")) {
            assertTrue(found.contains("sin PIN"))
            return
        }
        if (
            evidence.contains("no se pudo leer") ||
            evidence.contains("no leíd") ||
            evidence.contains("no está disponible") ||
            evidence.contains("no disponible")
        ) {
            assertTrue(
                found.contains("no se pudo leer") ||
                    found.contains("no leíd") ||
                    found.contains("no disponible"),
            )
            return
        }
        val marker = evidence.substringAfter(":").substringBefore(".").trim()
        assertTrue(marker.isNotEmpty())
        assertTrue(found.contains(marker))
    }

    @Test
    fun eachStatusCarriesTextAndEnoughContrast() {
        FindingStatus.entries.forEach { status ->
            assertTrue(status.label.isNotBlank())
            assertTrue(contrastRatio(status.foreground, status.background) >= 4.5)
        }
        assertEquals(null, visibleHeading("Indicadores", 0))
    }
}
