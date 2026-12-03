package com.lumina.security.core.history

/**
 * Tope único de retención del historial local.
 * Al superarlo se descarta el análisis más antiguo, no el más reciente.
 */
object HistoryPolicy {
    const val MAX_RECORDS = 30
}
