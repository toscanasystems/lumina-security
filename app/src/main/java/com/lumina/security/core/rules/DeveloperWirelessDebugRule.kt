package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity

/**
 * Exposición alta. Origen: la conjunción de [DeviceSnapshot.developerOptionsEnabled] y [DeviceSnapshot.adbWifiEnabled].
 * Solo cuando las dos lecturas son verdaderas hay un canal inalámbrico con el menú de desarrollador abierto. No repite el estado de la depuración USB.
 */
object DeveloperWirelessDebugRule : SecurityRule {
    override val id = CheckId.DEVELOPER_WIRELESS_DEBUG
    override val worstSeverity = Severity.MEDIUM
    override val maxExposure = Exposure.HIGH

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        val developer = snapshot.developerOptionsEnabled
        val wifi = snapshot.adbWifiEnabled
        val evidence = "Opciones de desarrollador: ${flag(developer)}. " +
            "Depuración inalámbrica: ${flag(wifi)}."
        return when {
            developer == true && wifi == true -> finding(
                severity = Severity.MEDIUM,
                confidence = Confidence.HIGH,
                evidence = evidence,
                explanation = "Este resultado solo cuenta la combinación: interruptor de desarrollador activo y depuración inalámbrica activa. No describe la depuración USB ni sustituye la comprobación de cada canal. No implica que alguien se haya conectado.",
                remediation = "Desactiva la depuración inalámbrica. Si no desarrollas en este teléfono, desactiva también las opciones de desarrollador.",
            )
            developer == false -> finding(
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                evidence = evidence,
                explanation = "Este resultado solo pregunta si el interruptor de desarrollador y la depuración inalámbrica están activos a la vez. El interruptor está apagado, así que la combinación no se cumple.",
                remediation = "Si no las vas a usar, déjalas desactivadas.",
            )
            developer == true && wifi == false -> finding(
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                evidence = evidence,
                explanation = "Este resultado solo pregunta por la combinación. El interruptor está activo y la depuración inalámbrica está apagada, así que la combinación no se cumple.",
                remediation = "Desactiva las opciones de desarrollador si no las estás usando.",
            )
            else -> finding(
                severity = Severity.INFO,
                confidence = Confidence.LOW,
                evidence = evidence,
                explanation = "Este resultado solo pregunta por la combinación y no pudo confirmarla. Lúmina no asume que la depuración inalámbrica esté apagada.",
                remediation = "Revisa en Opciones de desarrollador si la depuración inalámbrica está activa.",
            )
        }
    }
}

private fun flag(value: Boolean?): String = when (value) {
    true -> "activa"
    false -> "apagada"
    null -> "no leída"
}

private fun finding(
    severity: Severity,
    confidence: Confidence,
    evidence: String,
    explanation: String,
    remediation: String,
) = Finding(
    id = DeveloperWirelessDebugRule.id,
    title = "Desarrollador y depuración inalámbrica",
    severity = severity,
    confidence = confidence,
    exposure = DeveloperWirelessDebugRule.maxExposure,
    evidence = evidence,
    explanation = explanation,
    remediation = remediation,
    limitations = "La depuración inalámbrica existe desde Android 11. Si figura como no leída, el ajuste no está en esa versión o el sistema no dejó leerlo; no se afirma que esté apagada. La comprobación de depuración ADB informa el mismo ajuste por separado. No se ven equipos emparejados ni se confirma un acceso.",
)
