package com.lumina.security.core.report

import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.apps.AppListFilter
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class ReadableTextTest {
    @Test
    fun aLongPackageBreaksOnDotsAndTheDetailKeepsTheWholeName() {
        val packageName = "com.google.android.projection.gearhead.extra"
        assertTrue(packageName.length > 40)
        val shown = ReadableText.withPackageBreaks("Valor leído: $packageName")
        assertEquals("Valor leído: $packageName", ReadableText.plain(shown))
        assertTrue(ReadableText.breaksOnlyAtBoundaries(shown, columns = 16))
        val detail = "Ver $packageName"
        assertEquals(detail, ReadableText.plain(ReadableText.withPackageBreaks(detail)))
        assertTrue(detail.contains(packageName))
    }

    @Test
    fun filterLabelsFitTheMinimumWidthWithoutCuttingAWord() {
        val labels = AppInventory.filterOrder.map { "${it.label()} 406" } + "Últimos 30 días 406"
        assertEquals("Todas", AppListFilter.ALL.label())
        labels.forEach { label ->
            assertTrue(label, ReadableText.chipFits(label))
            assertTrue(ReadableText.breaksOnlyAtBoundaries(label))
        }
    }
}
