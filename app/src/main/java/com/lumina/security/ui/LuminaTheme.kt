package com.lumina.security.ui

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

/**
 * Colores medidos en https://www.toscanasystems.com/ el 2026-12-03.
 * `style-new.css` declara --toscana #2D9C9C y --toscana-dark #1A6B6B.
 * El botón relleno usa el degradado de esos dos. El texto blanco sobre
 * #2D9C9C no llega a 4,5, así que la acción sólida usa #1A6B6B.
 * El sitio no tiene tema oscuro: el oscuro reutiliza --toscana-lighter,
 * --gray-900 y --gray-300, que sí están en esa hoja.
 * No se usa el color dinámico del teléfono: en el A56 pintaba de café
 * los textos informativos.
 */
object LuminaPalette {
    const val colorMarca = 0xFF1A6B6B
    const val colorMarcaClaro = 0xFF2D9C9C
    const val colorMarcaOscuro = 0xFF7DD4D4
    const val colorMarcaSobre = 0xFFFFFFFF
    const val colorMarcaSobreOscuro = 0xFF111827
    const val textoPrincipal = 0xFF111827
    const val textoSecundario = 0xFF4B5563
    const val textoTerciario = 0xFF6B7280
    const val textoSobreOscuro = 0xFFF9FAFB
    const val textoSecundarioOscuro = 0xFFD1D5DB
    const val superficie = 0xFFFFFFFF
    const val superficieVariante = 0xFFE8F7F7
    const val superficieOscura = 0xFF111827
    const val superficieVarianteOscura = 0xFF1F2937
    const val estadoAtencion = 0xFF8C1D18
    const val estadoAtencionSobre = 0xFFFFFFFF
    const val estadoRevisar = 0xFF5C3B00
    const val estadoRevisarSobre = 0xFFFFF8E7
    const val estadoSinProblema = 0xFF0A4F49
    const val estadoSinProblemaSobre = 0xFFFFFFFF
    const val estadoNoLeido = 0xFF3A3A3E
    const val estadoNoLeidoSobre = 0xFFFFFFFF
}

private val LightColors = lightColorScheme(
    primary = Color(LuminaPalette.colorMarca),
    onPrimary = Color(LuminaPalette.colorMarcaSobre),
    secondary = Color(LuminaPalette.textoSecundario),
    onSecondary = Color(LuminaPalette.colorMarcaSobre),
    tertiary = Color(LuminaPalette.textoTerciario),
    onTertiary = Color(LuminaPalette.superficie),
    background = Color(LuminaPalette.superficie),
    onBackground = Color(LuminaPalette.textoPrincipal),
    surface = Color(LuminaPalette.superficie),
    onSurface = Color(LuminaPalette.textoPrincipal),
    surfaceVariant = Color(LuminaPalette.superficieVariante),
    onSurfaceVariant = Color(LuminaPalette.textoSecundario),
)

private val DarkColors = darkColorScheme(
    primary = Color(LuminaPalette.colorMarcaOscuro),
    onPrimary = Color(LuminaPalette.colorMarcaSobreOscuro),
    secondary = Color(LuminaPalette.textoSecundarioOscuro),
    onSecondary = Color(LuminaPalette.superficieOscura),
    tertiary = Color(LuminaPalette.textoTerciario),
    onTertiary = Color(LuminaPalette.superficie),
    background = Color(LuminaPalette.superficieOscura),
    onBackground = Color(LuminaPalette.textoSobreOscuro),
    surface = Color(LuminaPalette.superficieOscura),
    onSurface = Color(LuminaPalette.textoSobreOscuro),
    surfaceVariant = Color(LuminaPalette.superficieVarianteOscura),
    onSurfaceVariant = Color(LuminaPalette.textoSecundarioOscuro),
)

@Composable
fun LuminaTheme(content: @Composable () -> Unit) {
    MaterialTheme(
        colorScheme = if (isSystemInDarkTheme()) DarkColors else LightColors,
        content = content,
    )
}
