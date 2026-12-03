package com.lumina.security.core.history

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Severity

class HistoryFormatException(message: String) : IllegalArgumentException(message)

/**
 * Texto del historial. El byte de versión del archivo va fuera, en el sobre cifrado.
 *
 * LUMINA1: cinco campos por hallazgo, sin valor leído.
 * LUMINA2: el sexto campo es ese valor. Vacío significa que el registro no lo tiene.
 * Los dos se leen. Los guardados nuevos se escriben como LUMINA2.
 */
object ScanHistoryCodec {
    private const val LEGACY = "LUMINA1"
    private const val CURRENT = "LUMINA2"

    fun encode(records: List<ScanRecord>): ByteArray {
        val lines = ArrayList<String>(records.size * 2 + 2)
        lines += CURRENT
        lines += records.size.toString()
        records.forEach { record ->
            requireToken(record.appVersion, "versión")
            record.findings.forEach { requireToken(it.id, "id") }
            lines += listOf(
                record.recordedAtEpochMillis.toString(),
                record.appVersion,
                record.visibleScore.toString(),
                record.internalSum.toString(),
                record.theoreticalMaximum.toString(),
                record.findings.size.toString(),
            ).joinToString("\t")
            record.findings.forEach { finding ->
                val readValue = finding.readValue.orEmpty()
                    .replace('\t', ' ')
                    .replace('\n', ' ')
                    .replace('\r', ' ')
                lines += listOf(
                    finding.id,
                    finding.severity.name,
                    finding.confidence.name,
                    finding.exposure.name,
                    finding.points.toString(),
                    readValue,
                ).joinToString("\t")
            }
        }
        return lines.joinToString("\n").encodeToByteArray()
    }

    fun decode(bytes: ByteArray): List<ScanRecord> {
        val lines = bytes.decodeToString().split('\n')
        var index = 0
        fun next(): String {
            if (index > lines.lastIndex) throw HistoryFormatException("historial incompleto")
            return lines[index++]
        }
        val magic = next()
        val withReadValue = when (magic) {
            LEGACY -> false
            CURRENT -> true
            else -> throw HistoryFormatException("historial de otra versión")
        }
        val count = next().toIntOrNull() ?: throw HistoryFormatException("cantidad ilegible")
        if (count < 0) throw HistoryFormatException("cantidad ilegible")
        return List(count) {
            val header = next().split('\t')
            if (header.size != 6) throw HistoryFormatException("cabecera ilegible")
            val findingCount = header[5].toIntOrNull() ?: throw HistoryFormatException("hallazgos ilegibles")
            if (findingCount < 0) throw HistoryFormatException("hallazgos ilegibles")
            val findings = List(findingCount) {
                val parts = next().split('\t')
                val expected = if (withReadValue) 6 else 5
                if (parts.size != expected) throw HistoryFormatException("hallazgo ilegible")
                StoredFinding(
                    id = parts[0],
                    severity = enumValue(parts[1], Severity.entries),
                    confidence = enumValue(parts[2], Confidence.entries),
                    exposure = enumValue(parts[3], Exposure.entries),
                    points = parts[4].toIntOrNull() ?: throw HistoryFormatException("aporte ilegible"),
                    readValue = if (withReadValue) parts[5].ifBlank { null } else null,
                )
            }
            if (findings.map { it.id }.distinct().size != findings.size) {
                throw HistoryFormatException("id repetido")
            }
            ScanRecord(
                recordedAtEpochMillis = header[0].toLongOrNull()
                    ?: throw HistoryFormatException("fecha ilegible"),
                appVersion = header[1],
                visibleScore = header[2].toIntOrNull() ?: throw HistoryFormatException("puntuación ilegible"),
                internalSum = header[3].toIntOrNull() ?: throw HistoryFormatException("suma ilegible"),
                theoreticalMaximum = header[4].toIntOrNull()
                    ?: throw HistoryFormatException("máximo ilegible"),
                findings = findings,
            )
        }
    }

    private fun requireToken(value: String, label: String) {
        if (value.isEmpty() || value.any { it == '\t' || it == '\n' || it == '\r' }) {
            throw HistoryFormatException("$label ilegible")
        }
    }

    private fun <T : Enum<T>> enumValue(raw: String, values: List<T>): T =
        values.firstOrNull { it.name == raw } ?: throw HistoryFormatException("valor ilegible")
}
