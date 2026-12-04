package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.ProductLimits

/**
 * Exposición alta. Origen: [DeviceSnapshot.vpnActive] y [DeviceSnapshot.userCertificateSubjects].
 * Solo pide atención cuando las dos lecturas confirman VPN activa y al menos un certificado de usuario.
 */
object VpnWithUserCertificateRule : SecurityRule {
    override val id = CheckId.VPN_WITH_USER_CERTIFICATE
    override val worstSeverity = Severity.MEDIUM
    override val maxExposure = Exposure.HIGH

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        val vpn = snapshot.vpnActive
        val subjects = snapshot.userCertificateSubjects
        if (vpn == null || subjects == null) {
            return finding(
                severity = Severity.INFO,
                confidence = Confidence.LOW,
                evidence = "No se pudo comprobar la combinación de VPN y certificado de usuario.",
                explanation = "Falta la lectura de la VPN o la del almacén. No se afirma que la combinación esté ausente.",
                remediation = "Revisa el indicador de VPN y los certificados de usuario en los ajustes.",
            )
        }
        if (vpn && subjects.isNotEmpty()) {
            return finding(
                severity = Severity.MEDIUM,
                confidence = Confidence.HIGH,
                evidence = "VPN activa y certificados de usuario: ${subjects.size}.",
                explanation = "Hay una VPN activa y al menos un certificado de usuario. Esa combinación permite interceptar tráfico si el certificado es de quien opera la VPN.",
                remediation = "Si no reconoces la VPN o el certificado, desconecta la VPN y quita el certificado en los ajustes.",
            )
        }
        return finding(
            severity = Severity.OK,
            confidence = Confidence.HIGH,
            evidence = "No están las dos cosas a la vez: VPN activa y certificado de usuario.",
            explanation = "La lectura no encontró juntas una VPN activa y un certificado de usuario. Eso no certifica el tráfico.",
            remediation = "No hace falta cambiar estos ajustes por este resultado.",
        )
    }
}

private fun finding(
    severity: Severity,
    confidence: Confidence,
    evidence: String,
    explanation: String,
    remediation: String,
) = Finding(
    id = VpnWithUserCertificateRule.id,
    title = "VPN con certificado de usuario",
    severity = severity,
    confidence = confidence,
    exposure = VpnWithUserCertificateRule.maxExposure,
    evidence = evidence,
    explanation = explanation,
    remediation = remediation,
    limitations = "${ProductLimits.VPN_ACTIVE_NETWORK_LIMIT} No identifica la aplicación de la VPN ni demuestra que el tráfico esté interceptado. No confirma una infección.",
)
