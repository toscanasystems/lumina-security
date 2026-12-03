package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.ProductLimits

/**
 * Exposición baja. Origen: [DeviceSnapshot.vpnActive], la red activa y su transporte.
 * Ver una VPN no abre el teléfono: solo describe una ruta. El cruce con un certificado de usuario queda pendiente y esta regla no lo calcula.
 */
object VpnRule : SecurityRule {
    override val id = CheckId.VPN
    override val worstSeverity = Severity.INFO
    override val maxExposure = Exposure.LOW

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        return when (snapshot.vpnActive) {
            true -> finding(
                severity = Severity.INFO,
                confidence = Confidence.HIGH,
                evidence = "La red activa usa transporte VPN.",
                explanation = "La red activa usa una VPN. Puede ser una decisión tuya o un túnel que no reconoces. Lúmina no identifica la aplicación ni mira el contenido. El cruce con un certificado de usuario queda pendiente y no se calcula.",
                remediation = "Si no reconoces esa VPN, desconéctala en los ajustes de red.",
            )
            false -> finding(
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                evidence = "La red activa no usa transporte VPN.",
                explanation = "La red activa no es una VPN. Es un estado habitual.",
                remediation = "No hace falta activar una VPN por este resultado.",
            )
            null -> finding(
                severity = Severity.INFO,
                confidence = Confidence.LOW,
                evidence = "No se pudo consultar el transporte de red.",
                explanation = "Sin esa lectura no se puede decir si hay una VPN.",
                remediation = "Revisa el indicador de VPN en los ajustes de red.",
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
    id = VpnRule.id,
    title = "VPN activa",
    severity = severity,
    confidence = confidence,
    exposure = VpnRule.maxExposure,
    evidence = evidence,
    explanation = explanation,
    remediation = remediation,
    limitations = "${ProductLimits.VPN_ACTIVE_NETWORK_LIMIT} No se ve el nombre de la aplicación, el destino ni el contenido. Una VPN activa no indica un programa espía, y su ausencia no certifica el tráfico.",
)
