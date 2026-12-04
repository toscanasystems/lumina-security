package com.lumina.security.core.activity

import com.lumina.security.core.indicators.StalkerwareEntry
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ActivityInsightsTest {
    private val mb = 1024L * 1024L

    private fun app(
        name: String,
        foreground: Long = 0L,
        mobile: Long? = null,
        wifi: Long? = null,
        visible: Boolean = true,
        system: Boolean = false,
    ) = AppUsage(
        packageName = name,
        label = name,
        visible = visible,
        systemApp = system,
        foregroundMillis = foreground,
        lastUsedEpochMillis = 0L,
        mobileBytes = mobile,
        wifiBytes = wifi,
    )

    @Test
    fun totalBytesIsNullOnlyWhenNothingWasRead() {
        assertNull(app("a.b.c").totalBytes)
        assertEquals(5L, app("a.b.c", mobile = 5L).totalBytes)
        assertEquals(8L, app("a.b.c", mobile = 5L, wifi = 3L).totalBytes)
    }

    @Test
    fun dataWithoutForegroundNeedsBothNoForegroundAndEnoughData() {
        assertTrue(ActivityInsights.dataWithoutForeground(app("a.b.c", mobile = 12 * mb)))
        assertFalse(ActivityInsights.dataWithoutForeground(app("a.b.c", mobile = 2 * mb)))
        assertFalse(ActivityInsights.dataWithoutForeground(app("a.b.c", foreground = 60_000L, mobile = 50 * mb)))
        assertFalse(ActivityInsights.dataWithoutForeground(app("a.b.c")))
    }

    @Test
    fun userAppsExcludeSystemAndUnseenAndPutFlaggedFirst() {
        val rows = listOf(
            app("a.largo", foreground = 3_600_000L),
            app("a.datos", mobile = 30 * mb),
            app("a.sistema", foreground = 9_000_000L, system = true),
            app("a.oculta", foreground = 9_000_000L, visible = false),
            app("a.quieta"),
        )
        assertEquals(listOf("a.datos", "a.largo"), ActivityInsights.userApps(rows).map { it.packageName })
    }

    @Test
    fun unseenPackagesNeedForegroundAndNeverInventData() {
        val rows = listOf(
            app("x.uno", foreground = 1_000L, visible = false),
            app("x.dos", visible = false),
            app("a.visible", foreground = 5_000L),
        )
        assertEquals(listOf("x.uno"), ActivityInsights.unseen(rows).map { it.packageName })
    }

    @Test
    fun stalkerwareMatchesAnyPackageEvenIfLuminaCannotSeeIt() {
        val entry = StalkerwareEntry(
            family = "Ejemplo Spy",
            packages = listOf("com.ejemplo.espia"),
            certificates = emptyList(),
            source = "Fuente de prueba",
            listedOn = "2026-12-04",
        )
        val hidden = app("com.ejemplo.espia", foreground = 1_000L, visible = false)
        assertEquals(1, ActivityInsights.stalkerware(hidden, listOf(entry)).size)
        assertTrue(ActivityInsights.stalkerware(app("com.whatsapp"), listOf(entry)).isEmpty())
    }

    @Test
    fun durationAndBytesReadNaturally() {
        assertEquals("menos de 1 min", ActivityInsights.duration(30_000L))
        assertEquals("5 min", ActivityInsights.duration(5 * 60_000L))
        assertEquals("1 h", ActivityInsights.duration(60 * 60_000L))
        assertEquals("2 h 5 min", ActivityInsights.duration(125 * 60_000L))
        assertEquals("512 B", ActivityInsights.bytes(512L))
        assertEquals("2 KB", ActivityInsights.bytes(2048L))
        assertEquals("1.5 MB", ActivityInsights.bytes((1.5 * mb).toLong()))
        assertEquals("2.0 GB", ActivityInsights.bytes(2L * 1024L * mb))
    }

    @Test
    fun limitsSayThisIsNotDynamicAnalysis() {
        assertTrue(ActivityInsights.LIMITS.contains("No ejecuta ni intercepta"))
        assertTrue(ActivityInsights.LIMITS.contains("no confirma nada"))
    }
}
