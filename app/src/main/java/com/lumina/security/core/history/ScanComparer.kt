package com.lumina.security.core.history

import com.lumina.security.core.model.Severity
import com.lumina.security.core.model.displayName

data class SeverityShift(
    val id: String,
    val before: Severity,
    val after: Severity,
)

/**
 * [previous] es el análisis ya guardado. [current] es el que acaba de terminar.
 * La puntuación solo se resta si los dos guardaron el mismo máximo teórico.
 */
data class ScanComparison(
    val previous: ScanRecord,
    val current: ScanRecord,
    val comparable: Boolean,
    val appeared: List<StoredFinding>,
    val resolved: List<StoredFinding>,
    val severityChanged: List<SeverityShift>,
) {
    val scoreDelta: Int? =
        if (comparable) current.visibleScore - previous.visibleScore else null

    fun summary(): String {
        val score = if (!comparable) {
            "El máximo teórico pasó de ${previous.theoreticalMaximum} a ${current.theoreticalMaximum}. " +
                "Las puntuaciones no se comparan. Solo se contrastan los hallazgos que están en los dos análisis."
        } else {
            val delta = scoreDelta ?: 0
            val movement = when {
                delta > 0 -> "subió $delta"
                delta < 0 -> "bajó ${-delta}"
                else -> "no cambió"
            }
            "Mismo máximo teórico (${current.theoreticalMaximum}). " +
                "La puntuación pasó de ${previous.visibleScore} a ${current.visibleScore} ($movement)."
        }
        if (previous.appVersion == current.appVersion) return score
        return score + " Las versiones de la app son distintas: ${previous.appVersion} y ${current.appVersion}. " +
            "Eso no impide la comparación. Un peso pudo cambiar aunque el máximo coincida."
    }
}

object ScanComparer {
    fun compare(previous: ScanRecord, current: ScanRecord): ScanComparison {
        val comparable = previous.theoreticalMaximum == current.theoreticalMaximum
        val before = previous.findings.associateBy { it.id }
        val after = current.findings.associateBy { it.id }
        val shared = before.keys.intersect(after.keys).sorted()
        val severityChanged = shared.mapNotNull { id ->
            val from = before.getValue(id)
            val to = after.getValue(id)
            if (from.severity == to.severity) null else SeverityShift(id, from.severity, to.severity)
        }
        val appeared = if (comparable) {
            after.keys.subtract(before.keys).sorted().map { after.getValue(it) }
        } else {
            emptyList()
        }
        val resolved = if (comparable) {
            before.keys.subtract(after.keys).sorted().map { before.getValue(it) }
        } else {
            emptyList()
        }
        return ScanComparison(
            previous = previous,
            current = current,
            comparable = comparable,
            appeared = appeared,
            resolved = resolved,
            severityChanged = severityChanged,
        )
    }
}

fun SeverityShift.label(): String =
    "$id: de ${before.displayName()} a ${after.displayName()}"
