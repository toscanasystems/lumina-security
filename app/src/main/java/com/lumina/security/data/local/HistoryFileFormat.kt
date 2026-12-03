package com.lumina.security.data.local

/**
 * Primer byte de `scan-history.bin`, delante del IV.
 *
 * 1: el resto es el IV de 12 bytes que generó Keystore y el texto AES-GCM.
 * Un archivo anterior a este byte no lo lleva: el archivo entero es ese resto.
 *
 * Ese byte no distingue un archivo de esta generación de uno legado cuyo IV
 * empieza por 1. [FileScanHistoryStore] descifra el recorte y, si falla, el
 * archivo completo. El respaldo existe por ese azar y no se puede quitar:
 * sin él, un historial válido se trataría como dañado.
 *
 * Una versión futura que cambie el recorte tiene que repetir la misma
 * comprobación contra este sobre. Si solo lee su formato, los archivos
 * escritos con el byte 1 quedan ilegibles.
 */
object HistoryFileFormat {
    const val CURRENT: Byte = 1

    fun wrap(encrypted: ByteArray): ByteArray = byteArrayOf(CURRENT) + encrypted
}
