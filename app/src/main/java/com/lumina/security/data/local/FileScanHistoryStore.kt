package com.lumina.security.data.local

import com.lumina.security.core.history.HistoryFormatException
import com.lumina.security.core.history.HistoryPolicy
import com.lumina.security.core.history.ScanHistoryCodec
import com.lumina.security.core.history.ScanRecord
import com.lumina.security.domain.HistoryAccessException
import com.lumina.security.domain.HistoryEraseResult
import com.lumina.security.domain.HistoryFailure
import com.lumina.security.domain.HistoryStock
import com.lumina.security.domain.ScanHistoryStore
import java.io.File

class FileScanHistoryStore(
    private val file: File,
    private val cipher: HistoryCipher,
    private val maxRecords: Int = HistoryPolicy.MAX_RECORDS,
) : ScanHistoryStore {
    private val lock = Any()

    init {
        require(maxRecords > 0) { "El tope del historial tiene que ser mayor que cero." }
    }

    override fun loadAll(): List<ScanRecord> = synchronized(lock) { read() }

    override fun save(record: ScanRecord) = synchronized(lock) {
        val existing = read()
        val kept = (existing + record)
            .withIndex()
            .sortedWith(compareBy({ it.value.recordedAtEpochMillis }, { it.index }))
            .takeLast(maxRecords)
            .map { it.value }
        write(kept)
    }

    override fun archiveUnreadable(archivedAtEpochMillis: Long): String = synchronized(lock) {
        if (!file.exists()) {
            throw HistoryAccessException(HistoryFailure.WRITE, "No hay historial que conservar.")
        }
        val parent = file.parentFile
            ?: throw HistoryAccessException(HistoryFailure.WRITE, "No se pudo conservar el historial ilegible.")
        var candidate = File(parent, "${file.name}.unread-$archivedAtEpochMillis")
        var suffix = 2
        while (candidate.exists()) {
            candidate = File(parent, "${file.name}.unread-$archivedAtEpochMillis-$suffix")
            suffix++
        }
        if (!file.renameTo(candidate)) {
            candidate.writeBytes(file.readBytes())
            if (!file.delete()) {
                candidate.delete()
                throw HistoryAccessException(HistoryFailure.WRITE, "No se pudo conservar el historial ilegible.")
            }
        }
        candidate.name
    }

    override fun historyStock(): HistoryStock = synchronized(lock) {
        val targets = historyTargets()
        if (targets.isEmpty()) return HistoryStock(analysisCount = 0, names = emptyList())
        val count = if (!file.exists() || file.length() == 0L) {
            0
        } else {
            try {
                read().size
            } catch (_: Exception) {
                null
            }
        }
        val archives = targets.filter { ".unread-" in it.name }
        HistoryStock(
            analysisCount = count,
            names = targets.map { it.name },
            archivedBytes = archives.sumOf { it.length() },
        )
    }

    override fun eraseHistory(): HistoryEraseResult = synchronized(lock) {
        val deleted = ArrayList<String>()
        val failed = ArrayList<String>()
        var activeDeleted = false
        for (target in historyTargets()) {
            val active = target.absolutePath == file.absolutePath
            if (target.delete()) {
                deleted += target.name
                if (active) activeDeleted = true
            } else {
                failed += target.name
            }
        }
        HistoryEraseResult(deleted, failed, activeDeleted)
    }

    private fun historyTargets(): List<File> {
        val found = ArrayList<File>()
        if (file.exists() && file.length() > 0L) found += file
        val parent = file.parentFile ?: return found
        val prefix = "${file.name}.unread-"
        parent.listFiles()
            ?.filter { it.name.startsWith(prefix) }
            ?.sortedBy { it.name }
            ?.forEach { found += it }
        return found
    }

    private fun read(): List<ScanRecord> {
        if (!file.exists() || file.length() == 0L) return emptyList()
        val bytes = try {
            file.readBytes()
        } catch (error: Exception) {
            throw HistoryAccessException(HistoryFailure.WRITE, "No se pudo leer el historial local.", error)
        }
        val plain = try {
            open(bytes)
        } catch (error: HistoryAccessException) {
            throw error
        } catch (error: Exception) {
            throw HistoryAccessException(HistoryFailure.ENCRYPT, "No se pudo descifrar el historial local.", error)
        }
        return try {
            ScanHistoryCodec.decode(plain)
        } catch (error: HistoryFormatException) {
            throw HistoryAccessException(HistoryFailure.SERIALIZE, "El historial guardado no se pudo interpretar.", error)
        }
    }

    private fun write(records: List<ScanRecord>) {
        val plain = try {
            ScanHistoryCodec.encode(records)
        } catch (error: HistoryFormatException) {
            throw HistoryAccessException(HistoryFailure.SERIALIZE, "No se pudo preparar el registro del análisis.", error)
        }
        val encoded = try {
            HistoryFileFormat.wrap(cipher.encrypt(plain))
        } catch (error: HistoryAccessException) {
            throw error
        } catch (error: Exception) {
            throw HistoryAccessException(HistoryFailure.ENCRYPT, "No se pudo cifrar el historial local.", error)
        }
        try {
            val parent = file.parentFile
            if (parent != null && !parent.exists() && !parent.mkdirs()) {
                throw HistoryAccessException(HistoryFailure.WRITE, "No se pudo crear la carpeta del historial.")
            }
            val temporary = File(parent ?: file.absoluteFile.parentFile, "${file.name}.tmp")
            temporary.writeBytes(encoded)
            if (file.exists() && !file.delete()) {
                temporary.delete()
                throw HistoryAccessException(HistoryFailure.WRITE, "No se pudo reemplazar el historial local.")
            }
            if (!temporary.renameTo(file)) {
                file.writeBytes(temporary.readBytes())
                temporary.delete()
            }
        } catch (error: HistoryAccessException) {
            throw error
        } catch (error: Exception) {
            throw HistoryAccessException(HistoryFailure.WRITE, "No se pudo escribir el historial local.", error)
        }
    }

    /**
     * Lee el sobre descrito en [HistoryFileFormat]. El respaldo del archivo
     * completo forma parte de ese contrato y se queda aquí mientras el byte 1
     * pueda coincidir con el primer byte de un IV antiguo.
     */
    private fun open(bytes: ByteArray): ByteArray {
        if (bytes.isEmpty()) throw IllegalArgumentException("archivo vacío")
        if (bytes[0] == HistoryFileFormat.CURRENT) {
            try {
                return cipher.decrypt(bytes.copyOfRange(1, bytes.size))
            } catch (error: HistoryAccessException) {
                throw error
            } catch (error: Exception) {
                return try {
                    cipher.decrypt(bytes)
                } catch (_: Exception) {
                    throw error
                }
            }
        }
        return cipher.decrypt(bytes)
    }
}
