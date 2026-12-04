package com.lumina.security.core.indicators

import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TrackerCheckTest {
    private val example = KnownTracker(
        name = "com.ejemplo.sdk",
        source = "Lista de prueba, no es una fuente publicada",
        listedOn = "2026-12-03",
    )

    @Test
    fun anEmptyTrackerListSaysNothingIsLoaded() {
        val assessment = TrackerCheck.assess(
            listOf(ObservedApp("com.ejemplo.app", listOf("com.ejemplo.sdk"), apkRead = true)),
            KnownTrackers.entries,
        )
        assertEquals(TrackerAssessment.NoneLoaded, assessment)
        assertEquals("No hay SDKs de rastreo cargados en esta versión.", KnownTrackers.EMPTY_NOTE)
        assertTrue(KnownTrackers.entries.isEmpty())
    }

    @Test
    fun anUnreadApkIsNotMarkedEvenWhenTheNameWouldMatch() {
        val assessment = TrackerCheck.assess(
            listOf(ObservedApp("com.ejemplo.app", listOf("com.ejemplo.sdk.Clase"), apkRead = false)),
            listOf(example),
        )
        assertEquals(TrackerAssessment.Unread, assessment)
        assertEquals(
            "No se lee el APK de las aplicaciones. Lúmina no marca SDKs de rastreo.",
            KnownTrackers.UNREAD_NOTE,
        )
    }

    @Test
    fun aReadApkWithAListedNameIsMarkedWithItsSource() {
        val assessment = TrackerCheck.assess(
            listOf(
                ObservedApp("com.ejemplo.app", listOf("com.ejemplo.sdk.Clase"), apkRead = true),
                ObservedApp("com.otra.app", listOf("com.otra.Clase"), apkRead = true),
            ),
            listOf(example),
        )
        val hits = (assessment as TrackerAssessment.Checked).hits
        assertEquals(1, hits.size)
        assertEquals("com.ejemplo.app", hits.single().packageName)
        assertEquals("com.ejemplo.sdk", hits.single().sdkName)
        assertEquals(example.source, hits.single().source)
    }
}
