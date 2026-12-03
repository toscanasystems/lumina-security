package com.lumina.security.core.rules

import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.RuleCeiling

/**
 * Una comprobación local.
 *
 * [worstSeverity] y [maxExposure] se declaran juntas. El techo de la regla es
 * el impacto de esa severidad por el peso de esa exposición, con confianza alta.
 * No hay una segunda tabla de techos.
 *
 * El hallazgo puede traer una exposición menor, calculada de lo observado.
 * No puede traer una mayor: el máximo teórico dejaría de cubrirla y la
 * puntuación visible pasaría de 100.
 */
interface SecurityRule {
    val id: String
    val worstSeverity: Severity
    val maxExposure: Exposure
    fun evaluate(snapshot: DeviceSnapshot): Finding
}

fun SecurityRule.ceiling(): RuleCeiling = RuleCeiling(id, worstSeverity, maxExposure)
