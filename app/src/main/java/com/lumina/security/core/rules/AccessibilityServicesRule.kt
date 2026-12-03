package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity

private const val SERVICES_SHOWN = 8

/**
 * Exposición alta. Origen: ACCESSIBILITY_ENABLED y ENABLED_ACCESSIBILITY_SERVICES.
 * Un servicio activo puede ver la interfaz y hacer toques en otras aplicaciones. La severidad no sube a alta porque muchos son legítimos.
 */
object AccessibilityServicesRule : SecurityRule {
    override val id = CheckId.ACCESSIBILITY_SERVICES
    override val worstSeverity = Severity.MEDIUM
    override val maxExposure = Exposure.HIGH

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        val enabled = snapshot.accessibilityEnabled
        val services = snapshot.accessibilityServices
        val evidence = "Interruptor de accesibilidad: ${flag(enabled)}. " +
            "Servicios guardados: ${services?.size?.toString() ?: "no leídos"}. " +
            names(services)
        return when {
            enabled == null && services == null -> finding(
                severity = Severity.INFO,
                confidence = Confidence.LOW,
                evidence = evidence,
                explanation = "No se pudo leer la accesibilidad. No se asume que esté apagada.",
                remediation = "Revisa Ajustes, Accesibilidad, y desactiva servicios que no reconozcas.",
            )
            enabled == false -> finding(
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                evidence = evidence,
                explanation = "El interruptor general de accesibilidad está apagado.",
                remediation = "Déjalo apagado si no usas un lector de pantalla u otra herramienta de accesibilidad.",
            )
            enabled == true && services.isNullOrEmpty() -> finding(
                severity = Severity.LOW,
                confidence = if (services == null) Confidence.LOW else Confidence.HIGH,
                evidence = evidence,
                explanation = if (services == null) {
                    "El interruptor está activo, pero la lista de servicios no se pudo leer."
                } else {
                    "El interruptor está activo y la lista guardada está vacía."
                },
                remediation = "Abre Ajustes, Accesibilidad, y comprueba qué servicios siguen activos.",
            )
            enabled == true && !services.isNullOrEmpty() -> finding(
                severity = Severity.MEDIUM,
                confidence = Confidence.HIGH,
                evidence = evidence,
                explanation = "Hay servicios de accesibilidad activos. Pueden observar la pantalla y realizar toques si el sistema se lo permite. Varios son lectores de pantalla o gestores de contraseñas. Lúmina no examina qué hace cada uno.",
                remediation = "En Ajustes, Accesibilidad, desactiva los servicios que no reconozcas.",
            )
            else -> finding(
                severity = Severity.INFO,
                confidence = Confidence.LOW,
                evidence = evidence,
                explanation = "La lista de servicios se leyó, pero el interruptor general no. No se asume que esos servicios estén en marcha.",
                remediation = "Comprueba el interruptor de accesibilidad en los ajustes del sistema.",
            )
        }
    }
}

private fun names(services: List<String>?): String {
    if (services == null) return "Nombres: no leídos."
    if (services.isEmpty()) return "Nombres: ninguno."
    val shown = services.take(SERVICES_SHOWN).joinToString("; ")
    val hidden = services.size - SERVICES_SHOWN
    val body = if (hidden > 0) "$shown; y $hidden más" else shown
    return "Nombres: $body."
}

private fun flag(value: Boolean?): String = when (value) {
    true -> "activo"
    false -> "apagado"
    null -> "no leído"
}

private fun finding(
    severity: Severity,
    confidence: Confidence,
    evidence: String,
    explanation: String,
    remediation: String,
) = Finding(
    id = AccessibilityServicesRule.id,
    title = "Servicios de accesibilidad",
    severity = severity,
    confidence = confidence,
    exposure = AccessibilityServicesRule.maxExposure,
    evidence = evidence,
    explanation = explanation,
    remediation = remediation,
    limitations = "Solo se leen el interruptor y los nombres de componente que guarda el sistema. No hay conexión con esos servicios ni lectura de pantalla. La lista puede quedar guardada aunque el interruptor esté apagado. Un servicio activo no demuestra un abuso.",
)
