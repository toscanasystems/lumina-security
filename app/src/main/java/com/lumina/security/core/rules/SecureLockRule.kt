package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity

/**
 * Exposición alta. Origen: [DeviceSnapshot.deviceSecure], leído con KeyguardManager.isDeviceSecure.
 * Quien tiene el teléfono en la mano llega a lo que el bloqueo estaba cerrando.
 */
object SecureLockRule : SecurityRule {
    override val id = CheckId.SECURE_LOCK
    override val worstSeverity = Severity.HIGH
    override val maxExposure = Exposure.HIGH

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        val secure = snapshot.deviceSecure
        return when (secure) {
            true -> Finding(
                id = id,
                title = "Bloqueo seguro del dispositivo",
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                exposure = maxExposure,
                evidence = "KeyguardManager.isDeviceSecure = true.",
                explanation = "El sistema informa un bloqueo con PIN, patrón, contraseña o un método equivalente.",
                remediation = "No hace falta cambiar el bloqueo por este resultado. Evita patrones o PIN obvios.",
                limitations = lockLimitations,
            )
            false -> Finding(
                id = id,
                title = "Bloqueo seguro del dispositivo",
                severity = Severity.HIGH,
                confidence = Confidence.HIGH,
                exposure = maxExposure,
                evidence = "KeyguardManager.isDeviceSecure = false.",
                explanation = "El sistema informa que no hay un bloqueo de pantalla seguro. Cualquiera con el teléfono en la mano puede abrirlo.",
                remediation = "Configura un PIN, patrón o contraseña en los ajustes de bloqueo de pantalla.",
                limitations = lockLimitations,
            )
            null -> Finding(
                id = id,
                title = "Bloqueo seguro del dispositivo",
                severity = Severity.MEDIUM,
                confidence = Confidence.LOW,
                exposure = maxExposure,
                evidence = "KeyguardManager.isDeviceSecure no disponible.",
                explanation = "No se pudo consultar el estado del bloqueo.",
                remediation = "Revisa manualmente el bloqueo de pantalla en los ajustes de seguridad.",
                limitations = "Un fallo de lectura no significa que el bloqueo esté desactivado. $lockLimitations",
            )
        }
    }
}

private const val lockLimitations =
    "No se lee el PIN ni el patrón y no se mide su fortaleza. Un patrón simple también cuenta como bloqueo para esta API. Esto no dice nada del arranque verificado ni de malware."
