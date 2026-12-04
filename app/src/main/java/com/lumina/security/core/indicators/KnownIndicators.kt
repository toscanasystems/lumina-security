package com.lumina.security.core.indicators

/**
 * Indicadores conocidos, versionados con el proyecto.
 * Esta versión no trae ninguno: no hay una fuente citada dentro del repo,
 * y un nombre inventado marcaría aplicaciones legítimas.
 * Cada entrada futura necesita paquete o parte del nombre, familia, fuente y fecha.
 */
data class KnownIndicator(
    val pattern: String,
    val family: String,
    val source: String,
    val listedOn: String,
)

object KnownIndicators {
    val entries: List<KnownIndicator> = emptyList()

    const val EMPTY_NOTE = "No hay indicadores cargados en esta versión."

    const val NONE_NOTE = "No se encontró ninguna coincidencia contra la lista cargada."

    const val MATCH_NOTE =
        "Coincide con un indicador conocido. Esto no confirma una infección: requiere análisis externo."
}
