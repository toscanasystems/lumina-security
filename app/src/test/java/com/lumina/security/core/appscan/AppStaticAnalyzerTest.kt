package com.lumina.security.core.appscan

import com.lumina.security.core.indicators.StalkerwareMatch
import com.lumina.security.core.indicators.StalkerwareVia
import com.lumina.security.core.indicators.TrackerHit
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AppStaticAnalyzerTest {
    private val quiet = AppFacts(
        packageName = "com.ejemplo.app",
        label = "Ejemplo",
        versionName = "1.0",
        versionCode = 1,
        targetSdk = 36,
        minSdk = 26,
        systemApp = false,
        debuggable = false,
        allowBackup = false,
        cleartextTraffic = false,
        requestedPermissions = emptyList(),
        componentsRead = true,
        services = emptyList(),
        receivers = emptyList(),
        providers = emptyList(),
        signerSubject = "CN=Ejemplo,O=Ejemplo,C=GT",
        signerSha256 = "00",
    )

    private fun ids(facts: AppFacts, hits: List<TrackerHit> = emptyList()) =
        AppStaticAnalyzer.analyze(facts, hits).map { it.id }

    @Test
    fun aQuietAppProducesNoFindings() {
        assertTrue(AppStaticAnalyzer.analyze(quiet, emptyList()).isEmpty())
    }

    @Test
    fun debuggableAndDebugSignatureAreHigh() {
        val findings = AppStaticAnalyzer.analyze(
            quiet.copy(debuggable = true, signerSubject = "CN=Android Debug,O=Android,C=US"),
            emptyList(),
        )
        assertEquals(setOf("debuggable", "debug-signature"), findings.map { it.id }.toSet())
        assertTrue(findings.all { it.severity == AppSeverity.HIGH })
    }

    @Test
    fun targetSdkThresholdsAreGraded() {
        assertEquals(AppSeverity.MEDIUM, AppStaticAnalyzer.analyze(quiet.copy(targetSdk = 26), emptyList()).single().severity)
        assertEquals(AppSeverity.LOW, AppStaticAnalyzer.analyze(quiet.copy(targetSdk = 30), emptyList()).single().severity)
        assertTrue(AppStaticAnalyzer.analyze(quiet.copy(targetSdk = 33), emptyList()).isEmpty())
        assertTrue(AppStaticAnalyzer.analyze(quiet.copy(targetSdk = 0), emptyList()).isEmpty())
    }

    @Test
    fun anExportedServiceWithoutPermissionIsFlaggedAndOneWithPermissionIsNot() {
        val open = quiet.copy(services = listOf(ComponentFact("com.ejemplo.Servicio", exported = true, permission = null)))
        val finding = AppStaticAnalyzer.analyze(open, emptyList()).single()
        assertEquals("exported-service", finding.id)
        assertEquals(AppSeverity.MEDIUM, finding.severity)
        assertTrue(finding.detail.contains("com.ejemplo.Servicio"))
        val protectedService = quiet.copy(
            services = listOf(ComponentFact("com.ejemplo.Servicio", exported = true, permission = "com.ejemplo.PERMISO")),
        )
        assertTrue(AppStaticAnalyzer.analyze(protectedService, emptyList()).isEmpty())
        val internal = quiet.copy(services = listOf(ComponentFact("com.ejemplo.Servicio", exported = false, permission = null)))
        assertTrue(AppStaticAnalyzer.analyze(internal, emptyList()).isEmpty())
    }

    @Test
    fun componentRulesStaySilentWhenComponentsWereNotRead() {
        val facts = quiet.copy(
            componentsRead = false,
            services = listOf(ComponentFact("com.ejemplo.Servicio", exported = true, permission = null)),
        )
        assertTrue(AppStaticAnalyzer.analyze(facts, emptyList()).isEmpty())
    }

    @Test
    fun accessibilityNotificationAndAdminDeclarationsAreMedium() {
        val facts = quiet.copy(
            services = listOf(
                ComponentFact("a.Acc", true, "android.permission.BIND_ACCESSIBILITY_SERVICE"),
                ComponentFact("a.Notif", true, "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"),
            ),
            receivers = listOf(ComponentFact("a.Admin", true, "android.permission.BIND_DEVICE_ADMIN")),
        )
        val findings = AppStaticAnalyzer.analyze(facts, emptyList())
        assertEquals(
            setOf("accessibility-service", "notification-listener", "device-admin"),
            findings.map { it.id }.toSet(),
        )
        assertTrue(findings.all { it.severity == AppSeverity.MEDIUM })
    }

    @Test
    fun permissionsAreGradedAndSensitiveOnesAreOnlyInformative() {
        val facts = quiet.copy(
            requestedPermissions = listOf(
                "android.permission.SYSTEM_ALERT_WINDOW",
                "android.permission.MANAGE_EXTERNAL_STORAGE",
                "android.permission.REQUEST_INSTALL_PACKAGES",
                "android.permission.CAMERA",
                "android.permission.INTERNET",
            ),
        )
        val bySeverity = AppStaticAnalyzer.analyze(facts, emptyList()).associate { it.id to it.severity }
        assertEquals(AppSeverity.MEDIUM, bySeverity["overlay"])
        assertEquals(AppSeverity.MEDIUM, bySeverity["all-files"])
        assertEquals(AppSeverity.LOW, bySeverity["install-packages"])
        assertEquals(AppSeverity.INFO, bySeverity["sensitive-permissions"])
        assertNull(bySeverity["internet"])
    }

    @Test
    fun anSdkIsInformativeAndGroupedByName() {
        val hits = listOf(
            TrackerHit("a.b.c", "Ejemplo Analytics", "Analytics", "Fuente de prueba"),
            TrackerHit("a.b.c", "Ejemplo Analytics", "Analytics", "Fuente de prueba"),
            TrackerHit("a.b.c", "Otro SDK", "Ads", "Fuente de prueba"),
        )
        val findings = AppStaticAnalyzer.analyze(quiet, hits)
        assertEquals(listOf("tracker:Ejemplo Analytics", "tracker:Otro SDK"), findings.map { it.id })
        assertTrue(findings.all { it.severity == AppSeverity.INFO })
        assertTrue(findings.all { it.detail.contains("no confirma un uso indebido") })
    }

    @Test
    fun findingsComeOrderedFromHighToInformative() {
        val facts = quiet.copy(
            debuggable = true,
            allowBackup = true,
            cleartextTraffic = true,
            requestedPermissions = listOf("android.permission.CAMERA"),
        )
        val ranks = AppStaticAnalyzer.analyze(facts, emptyList()).map { it.severity.rank }
        assertEquals(ranks.sortedDescending(), ranks)
        assertFalse(ids(facts).isEmpty())
    }

    @Test
    fun aStalkerwareMatchIsHighAndSaysItDoesNotConfirm() {
        val matches = listOf(
            StalkerwareMatch("Ejemplo Spy", StalkerwareVia.PACKAGE, "Fuente de prueba"),
            StalkerwareMatch("Ejemplo Spy", StalkerwareVia.CERTIFICATE, "Fuente de prueba"),
        )
        val finding = AppStaticAnalyzer.analyze(quiet, emptyList(), matches).single()
        assertEquals("stalkerware:Ejemplo Spy", finding.id)
        assertEquals(AppSeverity.HIGH, finding.severity)
        assertTrue(finding.detail.contains("nombre de paquete y huella SHA-1 del certificado"))
        assertTrue(finding.detail.contains("No confirma"))
    }}
