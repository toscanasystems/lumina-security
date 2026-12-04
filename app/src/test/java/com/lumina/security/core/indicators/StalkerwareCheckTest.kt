package com.lumina.security.core.indicators

import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import com.lumina.security.feature.apps.stalkerwareLine
import org.junit.Test

class StalkerwareCheckTest {
    private val entry = StalkerwareEntry(
        family = "Ejemplo Spy",
        packages = listOf("com.ejemplo.espia"),
        certificates = listOf("31A6ECECD97CF39BC4126B8745CD94A7C30BF81C"),
        source = "Lista de prueba. https://example.invalid/ioc",
        listedOn = "2026-12-04",
    )

    private val ordinary = listOf(
        "com.android.vending",
        "com.google.android.gms",
        "com.whatsapp",
        "com.sec.android.app.launcher",
        "com.samsung.android.kgclient",
        "com.android.settings",
        "com.facebook.katana",
        "com.instagram.android",
        "com.google.android.youtube",
        "com.lumina.security",
        "gt.toscanasystems.guatecompras",
    )

    @Test
    fun anExactPackageMatchesAndANeighbourDoesNot() {
        val hit = StalkerwareCheck.matchPackage("com.ejemplo.espia", listOf(entry)).single()
        assertEquals("Ejemplo Spy", hit.family)
        assertEquals(StalkerwareVia.PACKAGE, hit.via)
        assertEquals(entry.source, hit.source)
        assertTrue(StalkerwareCheck.matchPackage("com.ejemplo.espia.extra", listOf(entry)).isEmpty())
        assertTrue(StalkerwareCheck.matchPackage("com.ejemplo", listOf(entry)).isEmpty())
        assertTrue(StalkerwareCheck.matchPackage("", listOf(entry)).isEmpty())
    }

    @Test
    fun aCertificateMatchesOnlyAFullSha1() {
        val hit = StalkerwareCheck.matchCertificate("31a6ececd97cf39bc4126b8745cd94a7c30bf81c", listOf(entry)).single()
        assertEquals(StalkerwareVia.CERTIFICATE, hit.via)
        assertTrue(StalkerwareCheck.matchCertificate("31A6ECEC", listOf(entry)).isEmpty())
        assertTrue(StalkerwareCheck.matchCertificate(null, listOf(entry)).isEmpty())
        assertTrue(StalkerwareCheck.matchCertificate("zz".repeat(20), listOf(entry)).isEmpty())
    }

    @Test
    fun anEntryWithoutSourceOrIndicatorsIsNotLoaded() {
        assertFalse(StalkerwareCheck.accepts(entry.copy(source = " ")))
        assertFalse(StalkerwareCheck.accepts(entry.copy(packages = emptyList(), certificates = emptyList())))
        assertTrue(StalkerwareCheck.matchPackage("com.ejemplo.espia", listOf(entry.copy(source = ""))).isEmpty())
    }

    @Test
    fun anAppMatchedByBothWaysShowsBothWithoutRepeating() {
        val matches = StalkerwareCheck.matchApp(
            "com.ejemplo.espia",
            "31A6ECECD97CF39BC4126B8745CD94A7C30BF81C",
            listOf(entry),
        )
        assertEquals(setOf(StalkerwareVia.PACKAGE, StalkerwareVia.CERTIFICATE), matches.map { it.via }.toSet())
        assertEquals(2, matches.size)
    }

    @Test
    fun theLoadedListIsCitedAndOrdinaryPackagesDoNotMatch() {
        val entries = KnownStalkerware.entries
        assertTrue(entries.size >= 100)
        assertTrue(entries.all { StalkerwareCheck.accepts(it) })
        assertTrue(entries.all { it.source.contains("github.com/AssoEchap/stalkerware-indicators") })
        assertTrue(entries.all { it.source.contains("CC BY 4.0") })
        assertTrue(entries.flatMap { it.certificates }.all { it.matches(Regex("[0-9A-F]{40}")) })
        ordinary.forEach { name ->
            assertTrue("$name no debe coincidir", StalkerwareCheck.matchPackage(name, entries).isEmpty())
        }
    }

    @Test
    fun aKnownEntryFromTheLoadedListMatches() {
        val matches = StalkerwareCheck.matchPackage("com.thetruth", KnownStalkerware.entries)
        assertEquals(listOf("TheTruthSpy"), matches.map { it.family })
    }

    @Test
    fun lineaSinCoincidenciasCitaLaFuenteSinVeredictoDeMalware() {
        val line = stalkerwareLine(emptyList())
        assertTrue(line.contains("Echap"))
        assertTrue(line.contains("CC BY 4.0"))
        assertFalse(line.contains("malware", ignoreCase = true))
    }
}
