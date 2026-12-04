package com.lumina.security.core.report

import com.lumina.security.core.appscan.AppAnalysis
import com.lumina.security.core.appscan.AppFacts
import com.lumina.security.core.appscan.AppOrigin
import com.lumina.security.core.appscan.AppStaticAnalyzer
import com.lumina.security.core.indicators.TrackerHit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class AppAnalysisReportTest {
    private val hostile = "<script>alert(1)</script>\"&'"

    private val facts = AppFacts(
        packageName = "com.ejemplo.app",
        label = hostile,
        versionName = "1.0",
        versionCode = 7,
        targetSdk = 30,
        minSdk = 26,
        systemApp = false,
        debuggable = true,
        allowBackup = true,
        cleartextTraffic = false,
        requestedPermissions = listOf("android.permission.CAMERA", hostile),
        componentsRead = true,
        services = emptyList(),
        receivers = emptyList(),
        providers = emptyList(),
        signerSubject = "CN=Ejemplo",
        signerSha256 = "ab",
    )

    private val hits = listOf(TrackerHit("com.ejemplo.app", "Ejemplo Analytics", "Analytics", "Fuente de prueba"))

    private fun input(facts: AppFacts = this.facts) = AppAnalysisReport.Input(
        appVersion = "0.9.0",
        generatedAtEpochMillis = 1_796_342_400_000L,
        analysis = AppAnalysis(
            origin = AppOrigin.FILE,
            facts = facts,
            findings = AppStaticAnalyzer.analyze(facts, hits),
            trackerHits = hits,
            apkRead = true,
            apkNote = null,
            classesRead = 12,
            dexFiles = 1,
        ),
    )

    @Test
    fun htmlEscapesEverythingFromTheManifestAndLoadsNothingExternal() {
        val html = AppAnalysisReport.render(input(), AppReportFormat.HTML)
        assertFalse(html.contains("<script"))
        assertFalse(html.contains("src="))
        assertFalse(html.contains("href="))
        assertFalse(html.contains("http://"))
        assertFalse(html.contains("https://"))
        assertTrue(html.contains("&lt;script&gt;alert(1)&lt;/script&gt;&quot;&amp;&#39;"))
        assertTrue(html.contains("Alto"))
        assertTrue(html.contains("Contiene el SDK Ejemplo Analytics"))
        assertTrue(html.contains("no sustituye una revisión profesional"))
    }

    @Test
    fun jsonCarriesTheFindingsTheLimitsAndNoPhonePaths() {
        val json = AppAnalysisReport.render(input(), AppReportFormat.JSON)
        assertTrue(json.startsWith("{"))
        assertTrue(json.contains("\"package_name\": \"com.ejemplo.app\""))
        assertTrue(json.contains("\"severity\": \"high\""))
        assertTrue(json.contains("\"origin\": \"file\""))
        assertTrue(json.contains("\"limits\""))
        assertTrue(json.contains("\"classes_read\": 12"))
        assertTrue(json.contains("\\u003c").not())
        assertFalse(json.contains("/data/"))
        assertFalse(json.contains("/storage/"))
        assertEquals(json.count { it == '{' }, json.count { it == '}' })
        assertEquals(json.count { it == '[' }, json.count { it == ']' })
    }

    @Test
    fun theFileNameIsSafeAndDated() {
        val name = AppAnalysisReport.fileName(input(facts.copy(packageName = "../mal/pa quete")), AppReportFormat.HTML)
        assertTrue(name.startsWith("lumina-app-"))
        assertTrue(name.endsWith(".html"))
        assertFalse(name.contains('/'))
        assertFalse(name.contains(' '))
        assertTrue(name.contains("2026-12-04"))
    }

    @Test
    fun anAppWithoutFindingsDoesNotClaimToBeSafe() {
        val quiet = facts.copy(debuggable = false, allowBackup = false, targetSdk = 36, requestedPermissions = emptyList())
        val empty = input(quiet).let { it.copy(analysis = it.analysis.copy(findings = emptyList(), trackerHits = emptyList())) }
        val html = AppAnalysisReport.render(empty, AppReportFormat.HTML)
        assertTrue(html.contains("No se encontró ninguna coincidencia contra las reglas cargadas"))
        assertTrue(html.contains("no significa que la aplicación sea segura"))
    }
}
