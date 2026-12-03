package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity

private const val SUBJECTS_SHOWN = 8

/**
 * Exposición alta. Origen: los alias user: de AndroidCAStore en [DeviceSnapshot.userCertificateSubjects].
 * Si una aplicación confía en ese almacén, el certificado alcanza su TLS. La severidad se queda en baja: un certificado solo suele ser de trabajo o de depuración y no demuestra intercepción.
 */
object UserCertificatesRule : SecurityRule {
    override val id = CheckId.USER_CERTIFICATES
    override val worstSeverity = Severity.LOW
    override val maxExposure = Exposure.HIGH

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        val subjects = snapshot.userCertificateSubjects
        if (subjects == null) {
            return finding(
                severity = Severity.INFO,
                confidence = Confidence.LOW,
                evidence = "AndroidCAStore no se pudo abrir.",
                explanation = "Sin el almacén de autoridades no se puede contar los certificados de usuario. No se asume que esté vacío.",
                remediation = "Revisa en Ajustes, Seguridad, Cifrado y credenciales, si hay certificados instalados.",
            )
        }
        if (subjects.isEmpty()) {
            return finding(
                severity = Severity.OK,
                confidence = Confidence.HIGH,
                evidence = "Certificados de usuario en AndroidCAStore: 0.",
                explanation = "La lectura encontró el almacén y no hay autoridades instaladas por el usuario.",
                remediation = "Si no instalas certificados de trabajo o de depuración, deja este almacén vacío.",
            )
        }
        return finding(
            severity = Severity.LOW,
            confidence = Confidence.HIGH,
            evidence = evidenceFor(subjects),
            explanation = "Hay certificados de usuario. Es habitual en el trabajo o al depurar. Por sí solo la severidad es baja: no demuestra que el tráfico esté siendo interceptado ni identifica quién lo instaló. El cruce con una VPN queda pendiente y no se calcula.",
            remediation = "En Ajustes, Seguridad, Cifrado y credenciales, quita los certificados que no reconozcas.",
        )
    }
}

private fun evidenceFor(subjects: List<String>): String {
    val shown = subjects.take(SUBJECTS_SHOWN).joinToString("; ")
    val hidden = subjects.size - SUBJECTS_SHOWN
    val names = if (hidden > 0) "$shown; y $hidden más" else shown
    return "Certificados de usuario en AndroidCAStore: ${subjects.size}. Sujetos: $names."
}

private fun finding(
    severity: Severity,
    confidence: Confidence,
    evidence: String,
    explanation: String,
    remediation: String,
) = Finding(
    id = UserCertificatesRule.id,
    title = "Certificados de usuario",
    severity = severity,
    confidence = confidence,
    exposure = UserCertificatesRule.maxExposure,
    evidence = evidence,
    explanation = explanation,
    remediation = remediation,
    limitations = "Se leen los alias user: de AndroidCAStore del usuario actual y el sujeto del certificado. No se leen claves privadas ni otros perfiles. Si un fabricante guarda estas autoridades en otro almacén, esta revisión no las ve. Un certificado presente no confirma intercepción.",
)
