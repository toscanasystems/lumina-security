package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity

/**
 * Exposición alta. Origen: el registro de NotificationListenerService activos.
 * No lee el contenido de las notificaciones. El alcance es el teléfono entero.
 */
object NotificationListenersRule : SecurityRule {
    override val id = CheckId.NOTIFICATION_LISTENERS
    override val worstSeverity = Severity.MEDIUM
    override val maxExposure = Exposure.HIGH

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        val listeners = snapshot.notificationListeners
        return when {
            listeners == null -> finding(
                severity = Severity.INFO,
                confidence = Confidence.LOW,
                evidence = "Suscriptores: no leídos.",
                explanation = "No se pudo leer quién está suscrito a las notificaciones. No se afirma que no haya ninguno.",
                remediation = "Revisa en los ajustes del sistema qué aplicaciones pueden leer notificaciones.",
            )
            listeners.isEmpty() -> finding(
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                evidence = "Suscriptores: ninguno.",
                explanation = "No hay aplicaciones registradas para leer notificaciones.",
                remediation = "No hace falta cambiar este ajuste por este resultado.",
            )
            else -> finding(
                severity = Severity.MEDIUM,
                confidence = Confidence.HIGH,
                evidence = "Suscriptores: ${listeners.joinToString(", ")}.",
                explanation = "Una app con este acceso puede leer todas tus notificaciones, incluidas las de mensajería y los códigos de verificación.",
                remediation = "En los ajustes del sistema, quita el acceso a notificaciones de las aplicaciones que no reconozcas.",
            )
        }
    }
}

private fun finding(
    severity: Severity,
    confidence: Confidence,
    evidence: String,
    explanation: String,
    remediation: String,
) = Finding(
    id = NotificationListenersRule.id,
    title = "Lectura de notificaciones",
    severity = severity,
    confidence = confidence,
    exposure = NotificationListenersRule.maxExposure,
    evidence = evidence,
    explanation = explanation,
    remediation = remediation,
    limitations = "Solo se lee el registro de quién está suscrito. No se lee el contenido de las notificaciones ni se abre la mensajería.",
)
