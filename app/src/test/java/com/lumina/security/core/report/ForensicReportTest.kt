package com.lumina.security.core.report

import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.apps.AppSight
import com.lumina.security.core.apps.RiskPermission
import com.lumina.security.core.model.DeviceAdminSight
import com.lumina.security.core.model.DeviceSnapshot
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.io.File
import java.time.Instant

class ForensicReportTest {
    @Test
    fun theFileKeepsUserPackagesAndSettingsAndDropsPathsIdentifiersAndPersonalContent() {
        val generatedAt = Instant.parse("2026-12-03T18:30:00Z").toEpochMilli()
        val text = ForensicReport.render(sample(generatedAt))
        File("build").mkdirs()
        File("build/forensic-example.json").writeText(text)

        assertEquals("lumina-forense-2026-12-03.json", ForensicReport.fileName(generatedAt))
        assertTrue(text.startsWith("{\n  \"header\": \"${ForensicReport.HEADER}\""))
        assertTrue(text.contains(ForensicReport.HEADER))
        assertTrue(text.contains("\"lumina_version\": \"0.3.0\""))
        assertTrue(text.contains("\"generated_at\": \"2026-12-03T18:30:00Z\""))
        assertTrue(text.contains(AppInventory.VISIBILITY_NOTE))

        assertTrue(text.contains("\"name\": \"com.synapmsg.app\""))
        assertTrue(text.contains("\"version_name\": \"2.4.1\""))
        assertTrue(text.contains("\"version_code\": 241"))
        assertTrue(text.contains("\"installer\": \"com.google.android.packageinstaller\""))
        assertTrue(text.contains("\"name\": \"com.virtunum.android\""))
        assertTrue(text.contains("\"version_name\": \"8.1.0\""))
        assertTrue(text.contains("\"name\": \"com.sygic.familywhere.android\""))
        assertTrue(text.contains("\"Cámara\""))
        assertTrue(text.contains("\"Ubicación\""))
        assertTrue(text.contains("\"name\": \"gt.toscanasystems.guatecompras\""))
        assertTrue(text.contains("\"installer\": \"null\""))
        assertTrue(text.contains("\"Tienda\""))
        assertTrue(text.contains("\"Usuario\""))

        assertTrue(text.contains("\"security_patch\": \"2026-11-01\""))
        assertTrue(text.contains("\"device_secure\": true"))
        assertTrue(text.contains("\"developer_options_enabled\": false"))
        assertTrue(text.contains("\"adb_enabled\": false"))
        assertTrue(text.contains("\"adb_wifi_enabled\": null"))
        assertTrue(text.contains("\"accessibility_enabled\": true"))
        assertTrue(text.contains("\"com.ejemplo.acceso/.Servicio\""))
        assertTrue(text.contains("\"package_name\": \"com.ejemplo.admin\""))
        assertTrue(text.contains("\"system_app\": false"))
        assertTrue(text.contains("CN=Prueba, O=\\\"Toscana\\\", C=GT"))

        assertFalse(text.contains("com.android.settings"))
        assertFalse(text.contains("com.lumina.security"))
        assertFalse(text.contains("/data/"))
        assertFalse(text.contains("/system/"))
        assertFalse(text.contains("/storage/"))
        assertFalse(text.contains("com.secreto.oyente"))
        assertFalse(text.contains("IDENTIFICADOR-QUE-NO-SALE"))
        assertFalse(text.contains("CONTENIDO-PERSONAL"))
        assertFalse(text.contains("android_id"))
        assertFalse(text.contains("imei"))
        assertFalse(text.contains("\"uid\""))
        assertFalse(text.contains("\"files\""))
        assertFalse(text.contains("\"path\""))
        assertFalse(text.contains("Alto"))
        assertFalse(text.contains("puntos"))
    }

    private fun sample(generatedAt: Long) = ForensicReport.Input(
        appVersion = "0.3.0",
        generatedAtEpochMillis = generatedAt,
        apps = listOf(
            sight(
                packageName = "com.android.settings",
                installer = null,
                system = true,
            ),
            sight(
                packageName = "com.lumina.security",
                installer = null,
                system = false,
                self = "com.lumina.security",
            ),
            sight(
                packageName = "com.synapmsg.app",
                installer = "com.google.android.packageinstaller",
                versionName = "2.4.1",
                versionCode = 241,
                risk = setOf(RiskPermission.NOTIFICATIONS),
            ),
            sight(
                packageName = "com.virtunum.android",
                installer = "com.android.vending",
                versionName = "8.1.0",
                versionCode = 810,
                risk = setOf(RiskPermission.NOTIFICATIONS),
            ),
            sight(
                packageName = "com.sygic.familywhere.android",
                installer = "com.android.vending",
                versionName = "5.6.2",
                versionCode = 562,
                risk = setOf(RiskPermission.CAMERA, RiskPermission.LOCATION),
            ),
            sight(
                packageName = "gt.toscanasystems.guatecompras",
                installer = null,
                versionName = "1.3.0",
                versionCode = 130,
            ),
        ),
        snapshot = DeviceSnapshot(
            sdkInt = 37,
            release = "IDENTIFICADOR-QUE-NO-SALE",
            securityPatch = "2026-11-01",
            deviceSecure = true,
            developerOptionsEnabled = false,
            adbEnabled = false,
            adbWifiEnabled = null,
            vpnActive = true,
            userCertificateSubjects = listOf("CN=Prueba, O=\"Toscana\", C=GT"),
            accessibilityEnabled = true,
            accessibilityServices = listOf("com.ejemplo.acceso/.Servicio"),
            notificationListeners = listOf("/data/data/com.secreto.oyente"),
            deviceAdmins = listOf(DeviceAdminSight(packageName = "com.ejemplo.admin", systemApp = false)),
            observedAtEpochMillis = generatedAt,
        ),
    )

    private fun sight(
        packageName: String,
        installer: String?,
        system: Boolean = false,
        self: String = "com.lumina.security",
        versionName: String = "",
        versionCode: Long = 0,
        risk: Set<RiskPermission> = emptySet(),
    ) = AppSight(
        packageName = packageName,
        label = packageName,
        installerPackage = installer,
        tags = AppInventory.tagsOf(packageName, system, installer, self),
        firstInstallTime = 1_700_000_000_000,
        lastUpdateTime = 1_700_000_000_000,
        systemApp = system,
        grantedRisk = risk,
        versionName = versionName,
        versionCode = versionCode,
    )
}
