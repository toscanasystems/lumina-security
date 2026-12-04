package com.lumina.security.core.apps

import com.lumina.security.core.report.visibleHeading
import com.lumina.security.core.history.ScanHistoryCodec
import com.lumina.security.feature.scan.ScanUiState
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

class AppInventoryTest {
    @Test
    fun playIsBothSystemAndStore() {
        val play = sight(
            packageName = "com.android.vending",
            installer = null,
            system = true,
        )
        assertTrue(AppTag.SYSTEM in play.tags)
        assertTrue(AppTag.STORE in play.tags)
        assertFalse(AppTag.USER in play.tags)
        val apps = listOf(play)
        assertEquals(listOf("com.android.vending"), AppInventory.apply(apps, AppListFilter.SYSTEM).map { it.packageName })
        assertEquals(listOf("com.android.vending"), AppInventory.apply(apps, AppListFilter.STORE).map { it.packageName })
    }

    @Test
    fun anApkInstallIsUserAndNotAStore() {
        val app = sight(
            packageName = "com.ejemplo.apk",
            installer = "com.android.packageinstaller",
            system = false,
        )
        assertEquals(setOf(AppTag.USER), app.tags)
        assertFalse(AppTag.STORE in app.tags)
        assertEquals(listOf("com.ejemplo.apk"), AppInventory.apply(listOf(app), AppListFilter.USER).map { it.packageName })
        assertTrue(AppInventory.apply(listOf(app), AppListFilter.STORE).isEmpty())
    }

    @Test
    fun luminaIsMarkedAsThisAppAndLeftOutOfTheCounts() {
        val self = sight(packageName = "com.lumina.security", installer = null, system = false, self = "com.lumina.security")
        val other = sight(packageName = "com.android.settings", installer = null, system = true)
        assertEquals(setOf(AppTag.SELF), self.tags)
        assertEquals("Esta aplicación", AppTag.SELF.label())
        val apps = listOf(self, other)
        assertEquals(1, AppInventory.count(apps, AppListFilter.ALL))
        assertEquals(1, AppInventory.count(apps, AppListFilter.SYSTEM))
        assertEquals(0, AppInventory.count(apps, AppListFilter.USER))
        assertEquals(0, AppInventory.count(apps, AppListFilter.STORE))
        assertEquals(listOf("com.lumina.security"), AppInventory.self(apps).map { it.packageName })
        assertFalse(AppInventory.markedAsRisk(self))
    }

    @Test
    fun aSystemCameraIsNotMarkedAndAUserLocationIsListed() {
        val camera = sight(
            packageName = "com.sec.android.app.camera",
            installer = null,
            system = true,
            risk = setOf(RiskPermission.CAMERA),
        )
        val user = sight(
            packageName = "com.ejemplo.mapa",
            installer = null,
            system = false,
            risk = setOf(RiskPermission.LOCATION),
        )
        assertFalse(AppInventory.markedAsRisk(camera))
        assertTrue(AppInventory.markedAsRisk(user))
        assertEquals("Permisos concedidos: Ubicación", AppInventory.permissionLine(user))
        assertEquals(listOf("com.ejemplo.mapa"), AppInventory.apply(listOf(camera, user), AppListFilter.USER).map { it.packageName })
        assertTrue(AppInventory.permissionLine(camera).contains("Cámara"))
    }

    @Test
    fun aUserInstalledPackageAppearsInTheUserFilter() {
        val user = sight(
            packageName = "com.ejemplo.usuario",
            installer = "com.android.vending",
            system = false,
        )
        assertTrue(AppTag.USER in user.tags)
        assertEquals(
            listOf("com.ejemplo.usuario"),
            AppInventory.apply(listOf(user), AppListFilter.USER).map { it.packageName },
        )
    }

    @Test
    fun aPackageWithoutLauncherIconStaysInTheList() {
        val hidden = sight(
            packageName = "com.ejemplo.sinicono",
            installer = null,
            system = false,
            launchable = false,
        )
        assertFalse(hidden.launchable)
        assertEquals(
            listOf("com.ejemplo.sinicono"),
            AppInventory.apply(listOf(hidden), AppListFilter.ALL).map { it.packageName },
        )
        assertEquals(
            listOf("com.ejemplo.sinicono"),
            AppInventory.apply(listOf(hidden), AppListFilter.USER).map { it.packageName },
        )
    }

    @Test
    fun theDefaultFilterIsUser() {
        assertEquals(AppListFilter.USER, AppInventory.defaultFilter)
        assertEquals(AppListFilter.USER, ScanUiState().appFilter)
        assertEquals(
            "Lúmina ve las aplicaciones con icono de inicio. Una aplicación oculta no aparece aquí.",
            AppInventory.VISIBILITY_NOTE,
        )
    }

    @Test
    fun theThirtyDayFilterKeepsFiveDaysAndDropsNinety() {
        val now = 1_800_000_000_000L
        val day = 24L * 60L * 60L * 1000L
        val recent = sight(
            packageName = "com.ejemplo.reciente",
            installer = null,
            firstInstall = now - 5 * day,
            lastUpdate = now,
        )
        val old = sight(
            packageName = "com.ejemplo.antigua",
            installer = null,
            firstInstall = now - 90 * day,
            lastUpdate = now - 90 * day,
        )
        val shown = AppInventory.installedSince(listOf(old, recent), now)
        assertEquals(listOf("com.ejemplo.reciente"), shown.map { it.packageName })
    }

    @Test
    fun recentInstallsStayAboveTheSeparatorAndEachGroupIsNewestFirst() {
        val now = 1_800_000_000_000L
        val day = 24L * 60L * 60L * 1000L
        val recentOlderUpdate = sight(
            packageName = "com.ejemplo.reciente",
            installer = null,
            firstInstall = now - 5 * day,
            lastUpdate = 100,
        )
        val recentNewerUpdate = sight(
            packageName = "com.ejemplo.reciennueva",
            installer = null,
            firstInstall = now - 2 * day,
            lastUpdate = 900,
        )
        val oldButJustUpdated = sight(
            packageName = "com.ejemplo.antigua",
            installer = null,
            firstInstall = now - 90 * day,
            lastUpdate = 5_000,
        )
        val described = AppInventory.rows(
            listOf(oldButJustUpdated, recentOlderUpdate, recentNewerUpdate),
            now,
            recentOnly = false,
        ).map { row ->
            when (row) {
                AppListRow.RecentHeading -> "RECENT"
                AppListRow.OlderHeading -> "OLDER"
                is AppListRow.Entry -> row.app.packageName
            }
        }
        assertEquals(
            listOf(
                "RECENT",
                "com.ejemplo.reciennueva",
                "com.ejemplo.reciente",
                "OLDER",
                "com.ejemplo.antigua",
            ),
            described,
        )
        assertEquals("Instaladas en los últimos 30 días", AppInventory.RECENT_HEADING)
        assertEquals("Instaladas hace más de 30 días", AppInventory.OLDER_HEADING)
        val onlyRecent = AppInventory.rows(
            listOf(oldButJustUpdated, recentNewerUpdate),
            now,
            recentOnly = true,
        )
        assertEquals(listOf(recentNewerUpdate.packageName), onlyRecent.filterIsInstance<AppListRow.Entry>().map { it.app.packageName })
        assertTrue(onlyRecent.none { it is AppListRow.OlderHeading })
        val onlyOld = AppInventory.rows(listOf(oldButJustUpdated), now, recentOnly = false)
        assertTrue(onlyOld.none { it is AppListRow.RecentHeading })
        assertEquals(null, visibleHeading(AppInventory.RECENT_HEADING, 0))
        assertEquals(AppInventory.OLDER_HEADING, visibleHeading(AppInventory.OLDER_HEADING, 1))
    }

    @Test
    fun theSameUpdateTimeSortsByLabelThenPackage() {
        val beta = sight(packageName = "com.a.primero", installer = null, label = "beta", lastUpdate = 10)
        val alfaLaterName = sight(packageName = "com.z.segundo", installer = null, label = "alfa", lastUpdate = 10)
        val alfaEarlierName = sight(packageName = "com.a.segundo", installer = null, label = "alfa", lastUpdate = 10)
        assertEquals(
            listOf("com.a.segundo", "com.z.segundo", "com.a.primero"),
            AppInventory.ordered(listOf(beta, alfaLaterName, alfaEarlierName)).map { it.packageName },
        )
    }

    @Test
    fun theFourRecentAppsKeepTheirExistingCategory() {
        val synap = sight(
            packageName = "com.synapmsg.app",
            installer = "com.google.android.packageinstaller",
            risk = setOf(RiskPermission.NOTIFICATIONS),
        )
        val virtunum = sight(
            packageName = "com.virtunum.android",
            installer = "com.android.vending",
            risk = setOf(RiskPermission.NOTIFICATIONS),
        )
        val family = sight(
            packageName = "com.sygic.familywhere.android",
            installer = "com.android.vending",
            risk = setOf(RiskPermission.CAMERA, RiskPermission.LOCATION),
        )
        val cotiza = sight(packageName = "gt.toscanasystems.guatecompras", installer = null)
        assertEquals(setOf(AppTag.USER), synap.tags)
        assertFalse(AppTag.STORE in synap.tags)
        assertEquals(setOf(AppTag.USER, AppTag.STORE), virtunum.tags)
        assertEquals(setOf(AppTag.USER, AppTag.STORE), family.tags)
        assertEquals(listOf("Cámara", "Ubicación"), AppInventory.permissionGroups(family))
        assertFalse(AppInventory.permissionGroups(family).joinToString().any { it.isDigit() })
        assertEquals(setOf(AppTag.USER), cotiza.tags)
        assertFalse(AppTag.STORE in cotiza.tags)
    }

    @Test
    fun updatesAreOrderedNewestFirst() {
        val older = sight(packageName = "com.ejemplo.vieja", installer = null, lastUpdate = 100)
        val newer = sight(packageName = "com.ejemplo.nueva", installer = null, lastUpdate = 500)
        assertEquals(
            listOf("com.ejemplo.nueva", "com.ejemplo.vieja"),
            AppInventory.ordered(listOf(older, newer)).map { it.packageName },
        )
    }

    @Test
    fun filterCountsPartitionSystemAndUserAndLetStoreOverlap() {
        val play = sight(packageName = "com.android.vending", installer = null, system = true)
        val user = sight(
            packageName = "com.ejemplo.usuario",
            installer = "com.android.vending",
            system = false,
        )
        val apps = listOf(play, user)
        assertTrue(AppTag.SYSTEM in play.tags && AppTag.STORE in play.tags)
        assertFalse(AppTag.USER in play.tags)
        assertTrue(AppTag.USER in user.tags && AppTag.STORE in user.tags)
        assertFalse(AppTag.SYSTEM in user.tags)
        assertEquals(2, AppInventory.count(apps, AppListFilter.ALL))
        assertEquals(1, AppInventory.count(apps, AppListFilter.SYSTEM))
        assertEquals(1, AppInventory.count(apps, AppListFilter.USER))
        assertEquals(2, AppInventory.count(apps, AppListFilter.STORE))
        assertEquals(
            AppInventory.count(apps, AppListFilter.ALL),
            AppInventory.count(apps, AppListFilter.SYSTEM) + AppInventory.count(apps, AppListFilter.USER),
        )
    }

    @Test
    fun aFullAnalysisKeepsTheScaleAndLeavesPackageNamesOutOfHistory() {
        val findings = SecurityRules.defaults.map { it.evaluate(worstSnapshot()) }
        assertEquals(SecurityRules.defaults.size, findings.size)
        val score = RiskScoreCalculator.calculate(findings)
        assertEquals(SecurityRules.theoreticalMaximum, score.theoreticalMaximum)
        val inventoryName = "com.ejemplo.usuario"
        val record = ScanRecord.from(
            findings = findings,
            score = score,
            recordedAtEpochMillis = 1_700_000_000_000,
            appVersion = "0.3.0",
        )
        val plain = ScanHistoryCodec.encode(listOf(record)).decodeToString()
        assertFalse(plain.contains("com.ejemplo"))
        assertFalse(plain.contains(inventoryName))
        assertTrue(plain.contains("1 oyente"))
        assertTrue(plain.contains("1 administrador no de sistema"))
        val directory = Files.createTempDirectory("lumina-apps")
        val file = directory.resolve("scan-history.bin").toFile()
        try {
            val key = KeyGenerator.getInstance("AES").apply { init(256) }.generateKey()
            FileScanHistoryStore(file, AesGcmHistoryCipher(key)).save(record)
            val raw = String(file.readBytes(), Charsets.ISO_8859_1)
            assertFalse(raw.contains("com.ejemplo"))
            assertFalse(raw.contains(inventoryName))
        } finally {
            file.parentFile?.deleteRecursively()
        }
    }

    private fun sight(
        packageName: String,
        installer: String?,
        system: Boolean = false,
        risk: Set<RiskPermission> = emptySet(),
        self: String = "com.lumina.security",
        launchable: Boolean = true,
        firstInstall: Long = 1_700_000_000_000,
        lastUpdate: Long = 1_700_000_000_000,
        label: String = packageName,
    ) = AppSight(
        packageName = packageName,
        label = label,
        installerPackage = installer,
        tags = AppInventory.tagsOf(packageName, system, installer, self),
        firstInstallTime = firstInstall,
        lastUpdateTime = lastUpdate,
        systemApp = system,
        launchable = launchable,
        grantedRisk = risk,
    )
}
