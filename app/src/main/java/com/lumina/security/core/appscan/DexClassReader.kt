package com.lumina.security.core.appscan

import java.io.File
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.util.zip.ZipFile

/**
 * Lee de un `classes.dex` los nombres de las clases que la aplicación define.
 * Solo recorre `class_defs`. Una clase que el código solo menciona no cuenta.
 * No ejecuta nada. Un archivo roto o truncado devuelve una lista vacía.
 */
object DexClassReader {
    const val MAX_DEX_BYTES = 80 * 1024 * 1024

    private const val HEADER_SIZE = 0x70
    private const val CLASS_DEF_SIZE = 32
    private const val MAX_DESCRIPTOR_BYTES = 1024

    fun classNames(dex: ByteArray): List<String> {
        if (dex.size < HEADER_SIZE) return emptyList()
        val magic = dex.copyOfRange(0, 4)
        if (!magic.contentEquals(byteArrayOf('d'.code.toByte(), 'e'.code.toByte(), 'x'.code.toByte(), 10))) {
            return emptyList()
        }
        val buffer = ByteBuffer.wrap(dex).order(ByteOrder.LITTLE_ENDIAN)
        val stringIdsSize = u32(buffer, 0x38)
        val stringIdsOff = u32(buffer, 0x3C)
        val typeIdsSize = u32(buffer, 0x40)
        val typeIdsOff = u32(buffer, 0x44)
        val classDefsSize = u32(buffer, 0x60)
        val classDefsOff = u32(buffer, 0x64)
        val limit = dex.size.toLong()
        if (stringIdsOff + stringIdsSize * 4 > limit) return emptyList()
        if (typeIdsOff + typeIdsSize * 4 > limit) return emptyList()
        if (classDefsOff + classDefsSize * CLASS_DEF_SIZE > limit) return emptyList()
        val names = ArrayList<String>(classDefsSize.coerceAtMost(200_000L).toInt())
        for (index in 0 until classDefsSize) {
            val classIndex = u32(buffer, (classDefsOff + index * CLASS_DEF_SIZE).toInt())
            if (classIndex >= typeIdsSize) continue
            val descriptorIndex = u32(buffer, (typeIdsOff + classIndex * 4).toInt())
            if (descriptorIndex >= stringIdsSize) continue
            val dataOffset = u32(buffer, (stringIdsOff + descriptorIndex * 4).toInt())
            descriptor(dex, dataOffset)?.let(names::add)
        }
        return names
    }

    private fun u32(buffer: ByteBuffer, position: Int): Long = buffer.getInt(position).toLong() and 0xFFFFFFFFL

    private fun descriptor(dex: ByteArray, offset: Long): String? {
        if (offset < 0 || offset >= dex.size) return null
        var position = offset.toInt()
        // Longitud en UTF-16 como ULEB128. Se salta: el texto termina en cero.
        var guard = 0
        while (position < dex.size && guard < 5) {
            val byte = dex[position].toInt()
            position += 1
            guard += 1
            if (byte and 0x80 == 0) break
        }
        val start = position
        var end = start
        var ascii = true
        while (end < dex.size && dex[end].toInt() != 0 && end - start < MAX_DESCRIPTOR_BYTES) {
            if (dex[end].toInt() < 0) ascii = false
            end += 1
        }
        if (end >= dex.size || end - start < 3) return null
        val text = String(dex, start, end - start, if (ascii) Charsets.ISO_8859_1 else Charsets.UTF_8)
        if (text.first() != 'L' || text.last() != ';') return null
        return text.substring(1, text.length - 1).replace('/', '.')
    }
}

data class DexScan(
    val classNames: List<String>,
    val dexFiles: Int,
    val skippedFiles: Int,
)

/** Abre el APK como ZIP y lee solo `classes.dex`, `classes2.dex`, y los siguientes. */
object ApkDexScanner {
    private val dexEntry = Regex("""classes\d*\.dex""")

    fun scan(apk: File): DexScan {
        val names = ArrayList<String>()
        var files = 0
        var skipped = 0
        ZipFile(apk).use { zip ->
            val entries = zip.entries()
            while (entries.hasMoreElements()) {
                val entry = entries.nextElement()
                if (entry.isDirectory || !dexEntry.matches(entry.name)) continue
                val size = entry.size
                if (size <= 0 || size > DexClassReader.MAX_DEX_BYTES) {
                    skipped += 1
                    continue
                }
                val bytes = zip.getInputStream(entry).use { it.readBytes() }
                files += 1
                names += DexClassReader.classNames(bytes)
            }
        }
        return DexScan(names, files, skipped)
    }
}
