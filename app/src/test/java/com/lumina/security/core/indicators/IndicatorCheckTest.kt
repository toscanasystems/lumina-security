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
        val glued = IndicatorCheck.assess(listOf("com.ejemplo.indicadorfalso"), listOf(example))
        assertTrue((glued as IndicatorAssessment.Checked).hits.isEmpty())
        val none = IndicatorCheck.assess(listOf("com.otra.aplicacion"), listOf(example))
        assertTrue((none as IndicatorAssessment.Checked).hits.isEmpty())
        assertEquals(
            "No se encontró ninguna coincidencia contra la lista cargada.",
            KnownIndicators.NONE_NOTE,
        )
    }

    @Test
    fun anEmptyListSaysNothingIsLoaded() {
        val assessment = IndicatorCheck.assess(listOf("com.ejemplo.indicador"), emptyList())
        assertEquals(IndicatorAssessment.NoneLoaded, assessment)
        assertEquals("No hay indicadores cargados en esta versión.", KnownIndicators.EMPTY_NOTE)
    }

    @Test
    fun aCitedEntryMatchesAndOneWithoutASourceDoesNotLoad() {
        assertTrue(KnownIndicators.entries.isNotEmpty())
        KnownIndicators.entries.forEach { indicator ->
            assertTrue(indicator.source.startsWith("http").or(indicator.source.contains("https://")))
            assertTrue(IndicatorCheck.accepts(indicator))
        }
        val cited = KnownIndicators.entries.first { it.pattern == "com.serv.services" }
        val hit = IndicatorCheck.assess(listOf("com.serv.services"), listOf(cited))
        assertEquals("NoviSpy", (hit as IndicatorAssessment.Checked).hits.single().family)
        val sourceless = cited.copy(source = " ")
        val dropped = IndicatorCheck.assess(listOf("com.serv.services"), listOf(sourceless))
        assertEquals(IndicatorAssessment.NoneLoaded, dropped)
    }

    @Test
    fun aBroadFragmentDoesNotMatchOrdinaryPackages() {
        val broad = listOf(
            KnownIndicator("com.*.spy", "Amplio", "Fuente de prueba", "2026-12-03"),
            KnownIndicator("com.android", "Amplio", "Fuente de prueba", "2026-12-03"),
            KnownIndicator("spy", "Amplio", "Fuente de prueba", "2026-12-03"),
            KnownIndicator("xx.an", "Corto", "Fuente de prueba", "2026-12-03"),
            KnownIndicator("it.taog", "Corto", "Fuente de prueba", "2026-12-03"),
        )
        assertTrue(broad.none { IndicatorCheck.accepts(it) })
        val ordinary = listOf(
            "com.android.vending",
            "com.google.android.gms",
            "com.google.android.projection.gearhead",
            "com.whatsapp",
            "com.sec.android.app.launcher",
            "com.samsung.android.kgclient",
            "com.android.settings",
        )
        val shipped = IndicatorCheck.assess(ordinary, KnownIndicators.entries)
        assertTrue((shipped as IndicatorAssessment.Checked).hits.isEmpty())
        val mixed = IndicatorCheck.assess(ordinary + "com.android.core", broad + KnownIndicators.entries)
        val hits = (mixed as IndicatorAssessment.Checked).hits
        assertEquals(listOf("com.android.core"), hits.map { it.packageName })
        assertTrue(hits.none { it.family == "Amplio" || it.family == "Corto" })
        val child = IndicatorCheck.assess(listOf("com.android.cored", "com.android.core.modulo"), KnownIndicators.entries)
        val childHits = (child as IndicatorAssessment.Checked).hits.map { it.packageName to it.family }
        assertEquals(
            listOf("com.android.cored" to "Morpheus", "com.android.core.modulo" to "Morpheus"),
            childHits,
        )
    }

    @Test
    fun matchesDoNotChangeTheScoreAndStayOutOfHistory() {
        val packageName = "com.serv.services"
        val before = RiskScoreCalculator.calculate(SecurityRules.defaults.map { it.evaluate(worstSnapshot()) })
        val assessment = IndicatorCheck.assess(listOf(packageName), KnownIndicators.entries)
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
