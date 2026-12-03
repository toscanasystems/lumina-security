package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity

/**
 * Exposición baja. Origen: solo Settings.Global.DEVELOPMENT_SETTINGS_ENABLED.
 * El interruptor abre un menú. No acepta conexiones; USB e inalámbrica son otras comprobaciones.
 */
object DeveloperOptionsRule : SecurityRule {
    override val id = CheckId.DEVELOPER_OPTIONS
    override val worstSeverity = Severity.LOW
    override val maxExposure = Exposure.LOW

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        return when (snapshot.developerOptionsEnabled) {
            false -> Finding(
                id = id,
                title = "Opciones de desarrollador",
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                exposure = maxExposure,
                evidence = "Settings.Global.DEVELOPMENT_SETTINGS_ENABLED = 0.",
                explanation = "Este resultado solo mira el interruptor de opciones de desarrollador. Figura desactivado. No habla de la depuración USB ni de la inalámbrica.",
                remediation = "Si no las necesitas, déjalas desactivadas.",
                limitations = developerLimitations,
            )
            true -> Finding(
                id = id,
                title = "Opciones de desarrollador",
                severity = Severity.LOW,
                confidence = Confidence.HIGH,
                exposure = maxExposure,
                evidence = "Settings.Global.DEVELOPMENT_SETTINGS_ENABLED = 1.",
                explanation = "Este resultado solo mira el interruptor de opciones de desarrollador. Está activo y deja ver un menú de depuración. No dice si la depuración USB o la inalámbrica están encendidas.",
                remediation = "Si no las usas, desactívalas en Ajustes > Sistema > Opciones de desarrollador.",
                limitations = developerLimitations,
            )
            null -> Finding(
                id = id,
                title = "Opciones de desarrollador",
                severity = Severity.INFO,
                confidence = Confidence.LOW,
                exposure = maxExposure,
                evidence = "Settings.Global.DEVELOPMENT_SETTINGS_ENABLED no se pudo leer.",
                explanation = "Este resultado solo mira el interruptor de opciones de desarrollador y no pudo leerlo. No asume que esté apagado.",
                remediation = "Revisa el estado en los ajustes del sistema.",
                limitations = "Un fallo de lectura no significa que las opciones estén apagadas. $developerLimitations",
            )
        }
    }
}

private const val developerLimitations =
    "Algunos fabricantes mueven este ajuste. Lúmina solo lee el valor global y no lo modifica. Tenerlo activo es habitual en quien desarrolla; no es evidencia de compromiso."
