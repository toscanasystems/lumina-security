package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.SecurityPolicy

/**
 * Exposición media. Origen: [DeviceSnapshot.sdkInt], un dato de todo el sistema.
 * No abre un canal ni la pantalla; el alcance es el del propio sistema, no el de un servicio en la red.
 */
object AndroidVersionRule : SecurityRule {
    override val id = CheckId.ANDROID_VERSION
    override val worstSeverity = Severity.HIGH
    override val maxExposure = Exposure.MEDIUM

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        val severity = when {
            snapshot.sdkInt >= SecurityPolicy.CURRENT_SUPPORT_FLOOR_SDK -> Severity.OK
            snapshot.sdkInt >= SecurityPolicy.AGING_SDK -> Severity.LOW
            snapshot.sdkInt >= SecurityPolicy.OUTDATED_SDK -> Severity.MEDIUM
            else -> Severity.HIGH
        }
        val release = snapshot.release.ifBlank { "desconocida" }
        return Finding(
            id = id,
            title = "Versión de Android",
            severity = severity,
            confidence = Confidence.HIGH,
            exposure = maxExposure,
            evidence = "Android $release (API ${snapshot.sdkInt}).",
            explanation = when (severity) {
                Severity.OK ->
                    "La versión está en el piso local de Lúmina o por encima (API ${SecurityPolicy.CURRENT_SUPPORT_FLOOR_SDK}, política del ${SecurityPolicy.REVIEWED_ON})."
                Severity.LOW ->
                    "La versión es anterior al piso local (API ${SecurityPolicy.CURRENT_SUPPORT_FLOOR_SDK}). Puede recibir menos novedades de seguridad."
                Severity.MEDIUM ->
                    "La versión queda en un tramo antiguo de la heurística local. Conviene comprobar si el fabricante aún publica actualizaciones."
                Severity.HIGH ->
                    "La versión está por debajo de Android 10 (API ${SecurityPolicy.OUTDATED_SDK}). Ese tramo acumula más tiempo sin el ritmo de parches de las versiones recientes."
                Severity.INFO ->
                    "Se leyó la versión del sistema."
            },
            remediation = "Revisa si hay una actualización del sistema e instálala cuando el fabricante la ofrezca.",
            limitations = "El umbral es una heurística local, no el calendario de soporte de Google ni del fabricante. Una versión reciente no demuestra que el dispositivo esté libre de malware.",
        )
    }
}
