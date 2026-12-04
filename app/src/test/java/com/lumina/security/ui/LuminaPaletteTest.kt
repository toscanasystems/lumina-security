package com.lumina.security.ui

import com.lumina.security.core.report.FindingStatus
import com.lumina.security.core.report.contrastRatio
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class LuminaPaletteTest {
    @Test
    fun everyReadingPairClearsTheNormalContrastFloor() {
        val normal = listOf(
            LuminaPalette.colorMarcaSobre to LuminaPalette.colorMarca,
            LuminaPalette.colorMarcaSobreOscuro to LuminaPalette.colorMarcaOscuro,
            LuminaPalette.colorMarcaOscuro to LuminaPalette.superficieOscura,
            LuminaPalette.textoPrincipal to LuminaPalette.superficie,
            LuminaPalette.textoSecundario to LuminaPalette.superficie,
            LuminaPalette.textoTerciario to LuminaPalette.superficie,
            LuminaPalette.textoSecundario to LuminaPalette.superficieVariante,
            LuminaPalette.textoSobreOscuro to LuminaPalette.superficieOscura,
            LuminaPalette.textoSecundarioOscuro to LuminaPalette.superficieOscura,
            LuminaPalette.estadoAtencionSobre to LuminaPalette.estadoAtencion,
            LuminaPalette.estadoRevisarSobre to LuminaPalette.estadoRevisar,
            LuminaPalette.estadoSinProblemaSobre to LuminaPalette.estadoSinProblema,
            LuminaPalette.estadoNoLeidoSobre to LuminaPalette.estadoNoLeido,
        )
        normal.forEach { (ink, ground) ->
            val ratio = contrastRatio(ink, ground)
            assertTrue("$ink sobre $ground quedó en $ratio", ratio >= 4.5)
        }
        val large = contrastRatio(LuminaPalette.textoPrincipal, LuminaPalette.superficie)
        assertTrue(large >= 3.0)
    }

    @Test
    fun statusColorsMatchThePaletteAndKeepTheirWords() {
        assertEquals(LuminaPalette.estadoAtencion, FindingStatus.ATTENTION.background)
        assertEquals(LuminaPalette.estadoAtencionSobre, FindingStatus.ATTENTION.foreground)
        assertEquals("Pide atención", FindingStatus.ATTENTION.label)
        assertEquals(LuminaPalette.estadoRevisar, FindingStatus.REVIEW.background)
        assertEquals(LuminaPalette.estadoRevisarSobre, FindingStatus.REVIEW.foreground)
        assertEquals("Conviene revisar", FindingStatus.REVIEW.label)
        assertEquals(LuminaPalette.estadoSinProblema, FindingStatus.CLEAR.background)
        assertEquals("Sin problema", FindingStatus.CLEAR.label)
        assertEquals(LuminaPalette.estadoNoLeido, FindingStatus.UNREAD.background)
        assertEquals("No se pudo leer", FindingStatus.UNREAD.label)
        assertTrue(LuminaPalette.estadoAtencion != LuminaPalette.colorMarca)
        assertTrue(LuminaPalette.estadoRevisar != LuminaPalette.textoSecundario)
    }
}
