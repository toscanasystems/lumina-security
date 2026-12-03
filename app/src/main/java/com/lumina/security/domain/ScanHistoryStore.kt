package com.lumina.security.domain

import com.lumina.security.core.history.ScanRecord

interface ScanHistoryStore {
    fun loadAll(): List<ScanRecord>

    fun save(record: ScanRecord)

    /**
     * Mueve el archivo ilegible a otro nombre y lo deja en disco.
     * No lo borra ni lo reescribe. Devuelve el nombre nuevo.
     */
    fun archiveUnreadable(archivedAtEpochMillis: Long): String
}

enum class HistoryFailure {
    KEY_UNAVAILABLE,
    ENCRYPT,
    WRITE,
    SERIALIZE,
}

class HistoryAccessException(
    val failure: HistoryFailure,
    message: String,
    cause: Throwable? = null,
) : Exception(message, cause)

fun historySaveNote(failure: HistoryFailure): String = when (failure) {
    HistoryFailure.KEY_UNAVAILABLE ->
        "No se pudo guardar: la clave del historial no está disponible en Android Keystore."
    HistoryFailure.ENCRYPT ->
        "No se pudo guardar: falló el cifrado."
    HistoryFailure.WRITE ->
        "No se pudo guardar: falló la escritura en el almacenamiento del teléfono."
    HistoryFailure.SERIALIZE ->
        "No se pudo guardar: no se pudo preparar el registro del análisis."
}

/** Cadena corta para el log de desarrollo. No incluye el contenido del análisis. */
fun Throwable.devCauseChain(): String {
    val parts = ArrayList<String>(4)
    var current: Throwable? = this
    var depth = 0
    while (current != null && depth < 4) {
        val text = current.message?.take(160).orEmpty()
        parts += "${current.javaClass.simpleName}: $text"
        current = current.cause
        depth++
    }
    return parts.joinToString(" | ")
}
