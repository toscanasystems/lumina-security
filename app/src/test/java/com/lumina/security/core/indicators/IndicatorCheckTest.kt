package com.lumina.security.core.indicators

import com.lumina.security.core.history.ScanHistoryCodec
import com.lumina.security.core.history.ScanRecord
import com.lumina.security.core.rules.SecurityRules
import com.lumina.security.core.rules.worstSnapshot
import com.lumina.security.core.security.RiskScoreCalculator
import com.lumina.security.data.local.AesGcmHistoryCipher
import com.lumina.security.data.local.FileScanHistoryStore
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import javax.crypto.KeyGenerator

class IndicatorCheckTest {
    private val example = KnownIndicator(
        pattern = "com.ejemplo.indicador",
        family = "Familia de ejemplo",
        source = "Lista de prueba, no es una fuente publicada",
        listedOn = "2026-12-03",
    )

    @Test
    fun aMatchingPackageProducesFamilyAndSource() {
        val assessment = IndicatorCheck.assess(listOf("com.ejemplo.indicador"), listOf(example))
        val hit = (assessment as IndicatorAssessment.Checked).hits.single()
        assertEquals("com.ejemplo.indicador", hit.packageName)
        assertEquals("Familia de ejemplo", hit.family)
        assertEquals("Lista de prueba, no es una fuente publicada", hit.source)
        assertEquals(
            "Coincide con un indicador conocido. Esto no confirma una infección: requiere análisis externo.",
            KnownIndicators.MATCH_NOTE,
        )
    }

    @Test
    fun aPartialNameMatchesAndAnUnrelatedPackageProducesNothing() {
        val assessment = IndicatorCheck.assess(
            listOf("com.ejemplo.indicador.extra", "com.otra.aplicacion"),
            listOf(example),
        )
        val hits = (assessment as IndicatorAssessment.Checked).hits
        assertEquals(listOf("com.ejemplo.indicador.extra"), hits.map { it.packageName })
        assertTrue(IndicatorCheck.hitsFor("com.otra.aplicacion", assessment).isEmpty())
        val none = IndicatorCheck.assess(listOf("com.otra.aplicacion"), listOf(example))
        assertTrue((none as IndicatorAssessment.Checked).hits.isEmpty())
        assertEquals(
            "No se encontró ninguna coincidencia contra la lista cargada.",
            KnownIndicators.NONE_NOTE,
        )
    }

    @Test
    fun anEmptyListSaysNothingIsLoaded() {
        val assessment = IndicatorCheck.assess(listOf("com.ejemplo.indicador"), KnownIndicators.entries)
        assertEquals(IndicatorAssessment.NoneLoaded, assessment)
        assertEquals("No hay indicadores cargados en esta versión.", KnownIndicators.EMPTY_NOTE)
        assertTrue(KnownIndicators.entries.isEmpty())
    }

    @Test
    fun matchesDoNotChangeTheScoreAndStayOutOfHistory() {
        val packageName = "com.ejemplo.indicador"
        val before = RiskScoreCalculator.calculate(SecurityRules.defaults.map { it.evaluate(worstSnapshot()) })
        val assessment = IndicatorCheck.assess(listOf(packageName), listOf(example))
        val after = RiskScoreCalculator.calculate(SecurityRules.defaults.map { it.evaluate(worstSnapshot()) })
        assertTrue(assessment is IndicatorAssessment.Checked)
        assertEquals(before.uncappedSum, after.uncappedSum)
        assertEquals(before.theoreticalMaximum, after.theoreticalMaximum)
        assertEquals(SecurityRules.theoreticalMaximum, after.theoreticalMaximum)
        val record = ScanRecord.from(
            findings = SecurityRules.defaults.map { it.evaluate(worstSnapshot()) },
            score = after,
            recordedAtEpochMillis = 1_700_000_000_000,
            appVersion = "0.4.0",
        )
        val plain = ScanHistoryCodec.encode(listOf(record)).decodeToString()
        assertFalse(plain.contains(packageName))
        assertFalse(plain.contains("Familia de ejemplo"))
        val directory = Files.createTempDirectory("lumina-indicators")
        val file = directory.resolve("scan-history.bin").toFile()
        try {
            val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            FileScanHistoryStore(file, AesGcmHistoryCipher(key)).save(record)
            val raw = String(file.readBytes(), Charsets.ISO_8859_1)
            assertFalse(raw.contains(packageName))
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }
}
