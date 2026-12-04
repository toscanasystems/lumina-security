package com.lumina.security.core.indicators

/**
 * Nombres de clase o de paquete de SDKs de rastreo, con su fuente.
 * Esta versión no trae ninguno: no hay una lista citada dentro del repo.
 */
data class KnownTracker(
    val name: String,
    val source: String,
    val listedOn: String,
)

object KnownTrackers {
    val entries: List<KnownTracker> = emptyList()

    const val EMPTY_NOTE = "No hay SDKs de rastreo cargados en esta versión."

    const val UNREAD_NOTE = "No se lee el APK de las aplicaciones. Lúmina no marca SDKs de rastreo."
}
