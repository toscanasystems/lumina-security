package com.lumina.security.core.security

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Severity

/**
 * Techo de una regla: el peor estado que esa regla puede emitir hoy,
 * con confianza alta. La puntuación visible es el porcentaje de la suma de estos techos.
 */
data class RuleCeiling(
    val id: String,
    val worstSeverity: Severity,
    val exposure: Exposure,
) {
    fun points(): Int =
        ScorePolicy.impact(worstSeverity) * ScorePolicy.exposureWeight(exposure) *
            ScorePolicy.CONFIDENCE_HIGH_PERCENT / 100
}

/**
 * Pesos enteros de la puntuación, revisados el [SecurityPolicy.REVIEWED_ON].
 *
 * puntos = impacto × exposición × confianza% / 100, con división entera.
 * visible = (suma interna × 100 + máximo teórico / 2) / máximo teórico.
 * La mitad sale del máximo que se pasa. No hay una constante de redondeo.
 * 100 es el peor estado de las reglas declaradas, no un tope aplicado a la suma.
 */
enum class ScoreBand {
    LOW,
    MIDDLE,
    HIGH,
}

fun ScoreBand.label(): String = when (this) {
    ScoreBand.LOW -> "Banda baja"
    ScoreBand.MIDDLE -> "Banda media"
    ScoreBand.HIGH -> "Banda alta"
}

object ScorePolicy {
    const val MAX_SCORE = 100

    const val IMPACT_OK = 0
    const val IMPACT_INFO = 4
    const val IMPACT_LOW = 12
    const val IMPACT_MEDIUM = 22
    const val IMPACT_HIGH = 28

    const val EXPOSURE_LOW = 1
    const val EXPOSURE_MEDIUM = 2
    const val EXPOSURE_HIGH = 3

    const val CONFIDENCE_LOW_PERCENT = 40
    const val CONFIDENCE_MEDIUM_PERCENT = 70
    const val CONFIDENCE_HIGH_PERCENT = 100

    fun impact(severity: Severity): Int = when (severity) {
        Severity.OK -> IMPACT_OK
        Severity.INFO -> IMPACT_INFO
        Severity.LOW -> IMPACT_LOW
        Severity.MEDIUM -> IMPACT_MEDIUM
        Severity.HIGH -> IMPACT_HIGH
    }

    fun exposureWeight(exposure: Exposure): Int = when (exposure) {
        Exposure.LOW -> EXPOSURE_LOW
        Exposure.MEDIUM -> EXPOSURE_MEDIUM
        Exposure.HIGH -> EXPOSURE_HIGH
    }

    fun confidencePercent(confidence: Confidence): Int = when (confidence) {
        Confidence.LOW -> CONFIDENCE_LOW_PERCENT
        Confidence.MEDIUM -> CONFIDENCE_MEDIUM_PERCENT
        Confidence.HIGH -> CONFIDENCE_HIGH_PERCENT
    }

    fun scoreBand(score: Int): ScoreBand = when {
        score <= 33 -> ScoreBand.LOW
        score <= 66 -> ScoreBand.MIDDLE
        else -> ScoreBand.HIGH
    }

    /**
     * Half-up a partir del máximo que se pasa.
     * No recorta a 100: superarlo indica que la suma pasó ese máximo.
     */
    fun visibleScore(internalSum: Int, theoreticalMaximum: Int): Int {
        if (internalSum <= 0 || theoreticalMaximum <= 0) return 0
        val halfUp = theoreticalMaximum / 2
        return (internalSum * MAX_SCORE + halfUp) / theoreticalMaximum
    }
}
