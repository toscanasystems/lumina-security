package com.lumina.security.core.model

enum class Severity {
    OK,
    INFO,
    LOW,
    MEDIUM,
    HIGH,
}

enum class Confidence {
    LOW,
    MEDIUM,
    HIGH,
}

/** Alcance del ajuste si el hallazgo es real. No es una probabilidad de ataque. */
enum class Exposure {
    LOW,
    MEDIUM,
    HIGH,
}

data class Finding(
    val id: String,
    val title: String,
    val severity: Severity,
    val confidence: Confidence,
    val exposure: Exposure,
    val evidence: String,
    val explanation: String,
    val remediation: String,
    val limitations: String,
)

fun Severity.displayName(): String = when (this) {
    Severity.OK -> "Sin hallazgo"
    Severity.INFO -> "Informativo"
    Severity.LOW -> "Bajo"
    Severity.MEDIUM -> "Medio"
    Severity.HIGH -> "Alto"
}

/** Título del bloque en la lista. Informativo no comparte rótulo con lo que pide atención. */
fun Severity.listSectionTitle(): String = when (this) {
    Severity.INFO -> "Informativos"
    else -> displayName()
}

/**
 * Texto del bloque, solo para informativos. No es una corrección pendiente.
 * Alto, medio, bajo y sin hallazgo no llevan esta nota.
 */
fun Severity.listSectionNote(): String? = when (this) {
    Severity.INFO -> "Conviene ver el dato. Por sí solo no es un ajuste que haya que cambiar, y su aporte es pequeño."
    else -> null
}

fun Confidence.displayName(): String = when (this) {
    Confidence.LOW -> "Baja"
    Confidence.MEDIUM -> "Media"
    Confidence.HIGH -> "Alta"
}

fun Exposure.displayName(): String = when (this) {
    Exposure.LOW -> "Baja"
    Exposure.MEDIUM -> "Media"
    Exposure.HIGH -> "Alta"
}

fun Finding.needsAttention(): Boolean = when (severity) {
    Severity.LOW, Severity.MEDIUM, Severity.HIGH -> true
    Severity.OK, Severity.INFO -> false
}

data class ReadingCoverage(
    val ok: Int,
    val attention: Int,
    val unread: Int,
)

/**
 * Una lectura con confianza baja no se cuenta como hallazgo confirmado:
 * el sistema no entregó el dato y la pantalla tiene que mostrarlo aparte.
 */
fun List<Finding>.readingCoverage(): ReadingCoverage {
    var ok = 0
    var attention = 0
    var unread = 0
    for (finding in this) {
        when {
            finding.confidence == Confidence.LOW -> unread++
            finding.needsAttention() -> attention++
            else -> ok++
        }
    }
    return ReadingCoverage(ok, attention, unread)
}
