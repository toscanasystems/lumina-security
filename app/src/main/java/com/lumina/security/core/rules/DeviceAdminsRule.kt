package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceAdminSight
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity

/**
 * Exposición alta. Origen: administradores activos del dispositivo.
 * Uno que no es de sistema, o cuya marca de sistema no se pudo leer, es hallazgo alto.
 */
object DeviceAdminsRule : SecurityRule {
    override val id = CheckId.DEVICE_ADMINS
    override val worstSeverity = Severity.HIGH
    override val maxExposure = Exposure.HIGH

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        val admins = snapshot.deviceAdmins
        val evidence = names(admins)
        return when {
            admins == null -> finding(
                severity = Severity.INFO,
                confidence = Confidence.LOW,
                evidence = evidence,
                explanation = "No se pudo leer la lista de administradores. No se afirma que no haya ninguno.",
                remediation = "Abre la pantalla de administradores en los ajustes del sistema.",
            )
            admins.isEmpty() -> finding(
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                evidence = evidence,
                explanation = "No hay administradores activos del dispositivo.",
                remediation = "No hace falta cambiar este ajuste por este resultado.",
            )
            admins.any { it.systemApp != true } -> finding(
                severity = Severity.HIGH,
                confidence = Confidence.HIGH,
                evidence = evidence,
                explanation = "Un administrador puede bloquear el teléfono, borrar sus datos y aplicar políticas.",
                remediation = "Abre la pantalla de administradores en los ajustes del sistema y desactiva los que no reconozcas.",
            )
            else -> finding(
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                evidence = evidence,
                explanation = "Los administradores activos son de sistema.",
                remediation = "No hace falta quitar un administrador de sistema por este resultado.",
            )
        }
    }
}

private fun names(admins: List<DeviceAdminSight>?): String {
    if (admins == null) return "Administradores: no leídos."
    if (admins.isEmpty()) return "Administradores: ninguno."
    return "Administradores: ${admins.joinToString(", ") { "${it.packageName} (${origin(it)})" }}."
}

private fun origin(admin: DeviceAdminSight): String = when (admin.systemApp) {
    true -> "de sistema"
    false -> "no es de sistema"
    null -> "no se pudo saber si es de sistema"
}

private fun finding(
    severity: Severity,
    confidence: Confidence,
    evidence: String,
    explanation: String,
    remediation: String,
) = Finding(
    id = DeviceAdminsRule.id,
    title = "Administradores del dispositivo",
    severity = severity,
    confidence = confidence,
    exposure = DeviceAdminsRule.maxExposure,
    evidence = evidence,
    explanation = explanation,
    remediation = remediation,
    limitations = "Solo se lee quién es administrador activo y, si el sistema lo muestra, si el paquete es de sistema. No se aplica ninguna política ni se borra nada.",
)
