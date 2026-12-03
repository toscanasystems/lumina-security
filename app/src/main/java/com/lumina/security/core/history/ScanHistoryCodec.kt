package com.lumina.security.core.history

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Severity

class HistoryFormatException(message: String) : IllegalArgumentException(message)

/**
 * Texto del historial, con la marca LUMINA1. El byte de versión del archivo va fuera, en el sobre cifrado.
 */
object ScanHistoryCodec {
    private const val MAGIC = "LUMINA1"

    fun encode(records: List<ScanRecord>): ByteArray {
        val lines = ArrayList<String>(records.size * 2 + 2)
        lines += MAGIC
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
                lines += listOf(
                    finding.id,
                    finding.severity.name,
                    finding.confidence.name,
                    finding.exposure.name,
                    finding.points.toString(),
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
        if (next() != MAGIC) throw HistoryFormatException("historial de otra versión")
        val count = next().toIntOrNull() ?: throw HistoryFormatException("cantidad ilegible")
        if (count < 0) throw HistoryFormatException("cantidad ilegible")
        return List(count) {
            val header = next().split('\t')
            if (header.size != 6) throw HistoryFormatException("cabecera ilegible")
            val findingCount = header[5].toIntOrNull() ?: throw HistoryFormatException("hallazgos ilegibles")
            if (findingCount < 0) throw HistoryFormatException("hallazgos ilegibles")
            val findings = List(findingCount) {
                val parts = next().split('\t')
                if (parts.size != 5) throw HistoryFormatException("hallazgo ilegible")
                StoredFinding(
                    id = parts[0],
                    severity = enumValue(parts[1], Severity.entries),
                    confidence = enumValue(parts[2], Confidence.entries),
                    exposure = enumValue(parts[3], Exposure.entries),
                    points = parts[4].toIntOrNull() ?: throw HistoryFormatException("aporte ilegible"),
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
