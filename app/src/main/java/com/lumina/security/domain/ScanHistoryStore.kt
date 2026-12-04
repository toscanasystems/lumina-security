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

    fun historyStock(): HistoryStock

    fun eraseHistory(): HistoryEraseResult
}

data class HistoryStock(
    val analysisCount: Int?,
    val names: List<String>,
    val archivedBytes: Long = 0,
) {
    val offersErase: Boolean get() = names.isNotEmpty()
}

data class HistoryEraseResult(
    val deletedNames: List<String>,
    val failedNames: List<String>,
    val activeDeleted: Boolean,
) {
    val fullyDeleted: Boolean get() = failedNames.isEmpty() && deletedNames.isNotEmpty()
}

fun HistoryStock.confirmText(): String {
    if (!offersErase) return "No hay historial guardado."
    val archived = names.count { ".unread-" in it }
    val analyses = when (analysisCount) {
        null -> "El historial no se puede leer."
        0 -> null
        1 -> "Hay 1 análisis guardado."
        else -> "Hay $analysisCount análisis guardados."
    }
    val archives = when (archived) {
        0 -> null
        1 -> "Hay 1 archivo archivado."
        else -> "Hay $archived archivos archivados."
    }
    val files = if (names.size == 1) "Hay 1 archivo para borrar." else "Hay ${names.size} archivos para borrar."
    return if (analysisCount == null) {
        "$analyses $files"
    } else {
        listOfNotNull(analyses, archives).joinToString(" ").ifBlank { files }
    }
}

fun HistoryStock.archiveLine(): String {
    val count = names.count { ".unread-" in it }
    return when (count) {
        0 -> "Archivados: ninguno."
        1 -> "Archivados: 1, ${approximateSize(archivedBytes)}."
        else -> "Archivados: $count, ${approximateSize(archivedBytes)}."
    }
}

fun approximateSize(bytes: Long): String = when {
    bytes <= 0L -> "0 KB"
    bytes < 1024L -> "menos de 1 KB"
    bytes < 1024L * 1024L -> "unos ${(bytes + 512) / 1024} KB"
    else -> "unos ${(bytes + 524288) / 1048576} MB"
}

fun HistoryEraseResult.summary(): String {
    val deleted = when (deletedNames.size) {
        0 -> null
        1 -> "Se borró 1 archivo."
        else -> "Se borraron ${deletedNames.size} archivos."
    }
    if (failedNames.isEmpty()) return deleted ?: "No había historial que borrar."
    val failed = "No se pudo borrar: ${failedNames.joinToString(", ")}."
    return if (deleted == null) failed else "$deleted $failed"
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
