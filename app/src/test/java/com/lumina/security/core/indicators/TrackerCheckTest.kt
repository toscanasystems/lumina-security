package com.lumina.security.core.indicators

import com.lumina.security.core.history.ScanHistoryCodec
import com.lumina.security.core.history.ScanRecord
import com.lumina.security.core.rules.SecurityRules
import com.lumina.security.core.rules.worstSnapshot
import com.lumina.security.data.local.AesGcmHistoryCipher
import com.lumina.security.data.local.FileScanHistoryStore
import com.lumina.security.core.security.RiskScoreCalculator
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.file.Files
import javax.crypto.KeyGenerator

class TrackerCheckTest {
    private val sourced = KnownTracker(
        signature = "com.ejemplo.sdk.rastreo",
        name = "Ejemplo Analytics",
        category = "Analytics",
        source = "Lista de prueba. https://example.invalid/trackers",
        listedOn = "2026-12-03",
    )

    private val ordinary = listOf(
        "com.android.vending",
        "com.google.android.gms",
        "com.google.android.projection.gearhead",
        "com.whatsapp",
        "com.sec.android.app.launcher",
        "com.samsung.android.kgclient",
        "com.android.settings",
        "com.facebook.katana",
        "com.facebook.orca",
        "com.instagram.android",
        "com.google.android.youtube",
        "com.google.android.apps.maps",
    )

    @Test
    fun anEmptyTrackerListSaysNothingIsLoaded() {
        val assessment = TrackerCheck.assess(
            listOf(ObservedApp("com.ejemplo.sdk.rastreo", listOf("com.ejemplo.sdk.rastreo.Clase"), apkRead = true)),
            emptyList(),
        )
        assertEquals(TrackerAssessment.NoneLoaded, assessment)
        assertEquals("No hay SDKs de rastreo cargados en esta versión.", KnownTrackers.EMPTY_NOTE)
    }

    @Test
    fun aSourcedEntryMatchesAndAnUnsourcedEntryIsNotLoaded() {
        val unsourced = sourced.copy(source = " ")
        assertFalse(TrackerCheck.accepts(unsourced))
        assertEquals(
            TrackerAssessment.NoneLoaded,
            TrackerCheck.assess(
                listOf(ObservedApp("com.ejemplo.sdk.rastreo", emptyList(), apkRead = false)),
                listOf(unsourced),
            ),
        )
        val assessment = TrackerCheck.assess(
            listOf(ObservedApp("com.ejemplo.sdk.rastreo", emptyList(), apkRead = false)),
            listOf(sourced, unsourced),
        )
        val hit = (assessment as TrackerAssessment.Checked).hits.single()
        assertEquals("com.ejemplo.sdk.rastreo", hit.packageName)
        assertEquals("Ejemplo Analytics", hit.sdkName)
        assertEquals("Analytics", hit.category)
        assertEquals(sourced.source, hit.source)
    }

    @Test
    fun anUnreadApkDoesNotUseClassNamesInsideTheFile() {
        val assessment = TrackerCheck.assess(
            listOf(ObservedApp("com.ejemplo.app", listOf("com.ejemplo.sdk.rastreo.Clase"), apkRead = false)),
            listOf(sourced),
        )
        assertTrue((assessment as TrackerAssessment.Checked).hits.isEmpty())
        assertEquals(
            "No se encontró ninguna coincidencia contra la lista cargada.",
            KnownTrackers.NONE_NOTE,
        )
        assertEquals(
            "El APK solo se lee cuando lo pides: con «Buscar SDKs» o «Analizar». Mientras tanto solo se compara el nombre del paquete.",
            KnownTrackers.UNREAD_NOTE,
        )
    }

    @Test
    fun aReadClassNameMatchesOnlyTheSpecificSignature() {
        val assessment = TrackerCheck.assess(
            listOf(
                ObservedApp("com.ejemplo.app", listOf("com.ejemplo.sdk.rastreo.Clase"), apkRead = true),
                ObservedApp("com.ejemplo.sdk.rastreoextra", listOf("com.ejemplo.otra.Clase"), apkRead = true),
            ),
            listOf(sourced),
        )
        val hits = (assessment as TrackerAssessment.Checked).hits
        assertEquals(listOf("com.ejemplo.app"), hits.map { it.packageName })
    }

    @Test
    fun aShortOrGenericSignatureDoesNotMatchOrdinaryPackages() {
        val generic = listOf(
            KnownTracker("ads", "Corto", "Analytics", sourced.source, "2026-12-03"),
            KnownTracker("com.google", "Amplio", "Analytics", sourced.source, "2026-12-03"),
            KnownTracker("com.facebook", "Amplio", "Analytics", sourced.source, "2026-12-03"),
        )
        assertTrue(generic.none { TrackerCheck.accepts(it) })
        val shipped = TrackerCheck.assess(
            ordinary.map { ObservedApp(it, emptyList(), apkRead = false) },
            KnownTrackers.entries + generic,
        )
        assertTrue((shipped as TrackerAssessment.Checked).hits.isEmpty())
    }

    @Test
    fun shippedTrackersAreCitedAndDoNotChangeTheScoreOrHistory() {
        assertTrue(KnownTrackers.entries.isNotEmpty())
        assertTrue(KnownTrackers.entries.all { TrackerCheck.accepts(it) })
        assertTrue(KnownTrackers.entries.all { it.source.startsWith("Exodus Privacy. https://") })
        val adjust = KnownTrackers.entries.single { it.signature == "com.adjust.sdk" }
        val before = RiskScoreCalculator.calculate(SecurityRules.defaults.map { it.evaluate(worstSnapshot()) })
        val assessment = TrackerCheck.assess(
            listOf(ObservedApp(adjust.signature, emptyList(), apkRead = false)),
            KnownTrackers.entries,
        )
        val after = RiskScoreCalculator.calculate(SecurityRules.defaults.map { it.evaluate(worstSnapshot()) })
        val hit = (assessment as TrackerAssessment.Checked).hits.single()
        assertEquals("Adjust", hit.sdkName)
        assertEquals(before.score, after.score)
        assertEquals(before.uncappedSum, after.uncappedSum)
        assertEquals(before.theoreticalMaximum, after.theoreticalMaximum)
        assertEquals(SecurityRules.theoreticalMaximum, after.theoreticalMaximum)
        assertEquals(668, after.theoreticalMaximum)
        val record = ScanRecord.from(
            findings = SecurityRules.defaults.map { it.evaluate(worstSnapshot()) },
            score = after,
            recordedAtEpochMillis = 1_700_000_000_000,
            appVersion = "0.8.0",
        )
        val plain = ScanHistoryCodec.encode(listOf(record)).decodeToString()
        assertFalse(plain.contains(adjust.signature))
        assertFalse(plain.contains(hit.sdkName))
        assertFalse(plain.contains("Facebook Ads"))
        assertFalse(plain.contains("Exodus Privacy"))
        val directory = Files.createTempDirectory("lumina-trackers")
        val file = directory.resolve("scan-history.bin").toFile()
        try {
            val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            FileScanHistoryStore(file, AesGcmHistoryCipher(key)).save(record)
            val raw = String(file.readBytes(), Charsets.ISO_8859_1)
            assertFalse(raw.contains(adjust.signature))
            assertFalse(raw.contains("Facebook Ads"))
            assertFalse(raw.contains("Exodus Privacy"))
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    @Test
    fun definedClassesMatchBySignaturePrefixAndNothingElse() {
        val hits = TrackerCheck.hitsInClasses(
            "com.ejemplo.app",
            listOf(
                "com.ejemplo.sdk.rastreo.Clase\$Interna",
                "com.ejemplo.sdk.rastreo.otro.Otra",
                "com.ejemplo.sdk.rastreoextra.Otra",
                "com.ejemplo.app.Main",
            ),
            listOf(sourced),
        )
        assertEquals(listOf("Ejemplo Analytics"), hits.map { it.sdkName })
        assertEquals("com.ejemplo.app", hits.single().packageName)
        assertEquals(sourced.source, hits.single().source)
    }

    @Test
    fun classesFindNothingWithoutAUsableList() {
        val classes = listOf("com.ejemplo.sdk.rastreo.Clase")
        assertTrue(TrackerCheck.hitsInClasses("a.b.c", classes, emptyList()).isEmpty())
        assertTrue(TrackerCheck.hitsInClasses("a.b.c", classes, listOf(sourced.copy(source = ""))).isEmpty())
        assertTrue(TrackerCheck.hitsInClasses("a.b.c", emptyList(), listOf(sourced)).isEmpty())
    }}
