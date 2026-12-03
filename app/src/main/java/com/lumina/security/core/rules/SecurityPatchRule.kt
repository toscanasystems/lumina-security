package com.lumina.security.core.rules

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.security.SecurityPolicy
import java.time.DateTimeException
import java.time.Instant
import java.time.LocalDate
import java.time.ZoneOffset
import java.time.temporal.ChronoUnit

internal data class ParsedPatch(
    val date: LocalDate,
    val dayAssumed: Boolean,
)

internal fun parseSecurityPatch(raw: String): ParsedPatch? {
    val text = raw.trim()
    return try {
        when {
            FULL_DATE.matches(text) -> ParsedPatch(LocalDate.parse(text), dayAssumed = false)
            YEAR_MONTH.matches(text) -> ParsedPatch(LocalDate.parse("$text-01"), dayAssumed = true)
            else -> null
        }
    } catch (_: DateTimeException) {
        null
    }
}

private val FULL_DATE = Regex("""\d{4}-\d{2}-\d{2}""")
private val YEAR_MONTH = Regex("""\d{4}-\d{2}""")

/**
 * Exposición alta. Origen: [DeviceSnapshot.securityPatch].
 * La fecha aplica a los componentes del sistema que ese parche cubre, no a un solo ajuste.
 */
object SecurityPatchRule : SecurityRule {
    override val id = CheckId.SECURITY_PATCH
    override val worstSeverity = Severity.HIGH
    override val maxExposure = Exposure.HIGH

    override fun evaluate(snapshot: DeviceSnapshot): Finding {
        val raw = snapshot.securityPatch?.trim().orEmpty()
        if (raw.isEmpty()) {
            return patchFinding(
                severity = Severity.MEDIUM,
                confidence = Confidence.LOW,
                evidence = "Build.VERSION.SECURITY_PATCH no está disponible.",
                explanation = "Sin fecha de parche no se puede estimar qué tan al día está el sistema.",
                remediation = "Abre Ajustes, busca la actualización de seguridad y anota el nivel del parche.",
            )
        }
        val parsed = parseSecurityPatch(raw)
        if (parsed == null) {
            return patchFinding(
                severity = Severity.MEDIUM,
                confidence = Confidence.LOW,
                evidence = "Valor recibido: $raw.",
                explanation = "El valor no tiene el formato de fecha esperado (aaaa-mm o aaaa-mm-dd).",
                remediation = "Comprueba el nivel del parche en los ajustes del sistema.",
            )
        }
        val observed = Instant.ofEpochMilli(snapshot.observedAtEpochMillis)
            .atZone(ZoneOffset.UTC)
            .toLocalDate()
        val age = ChronoUnit.DAYS.between(parsed.date, observed)
        val confidence = if (parsed.dayAssumed) Confidence.MEDIUM else Confidence.HIGH
        val evidence = buildString {
            append("Parche de seguridad: $raw. ")
            append("Edad calculada en UTC: $age días (fecha de referencia $observed).")
            if (parsed.dayAssumed) {
                append(" El día se asumió como 01 porque el sistema solo informó año y mes.")
            }
        }
        return when {
            age < 0 -> patchFinding(
                severity = Severity.INFO,
                confidence = Confidence.MEDIUM,
                evidence = evidence,
                explanation = "La fecha del parche es posterior a la fecha del dispositivo. Puede haber un desfase de reloj.",
                remediation = "Comprueba que la fecha y la zona horaria del teléfono sean correctas y vuelve a analizar.",
            )
            age <= SecurityPolicy.PATCH_STALE_DAYS -> patchFinding(
                severity = Severity.OK,
                confidence = confidence,
                evidence = evidence,
                explanation = "El parche tiene $age días, dentro del umbral local de ${SecurityPolicy.PATCH_STALE_DAYS} días (política del ${SecurityPolicy.REVIEWED_ON}).",
                remediation = "Sigue instalando las actualizaciones de seguridad cuando aparezcan.",
            )
            age <= SecurityPolicy.PATCH_CRITICAL_DAYS -> patchFinding(
                severity = Severity.MEDIUM,
                confidence = confidence,
                evidence = evidence,
                explanation = "El parche tiene $age días. Supera el umbral local de ${SecurityPolicy.PATCH_STALE_DAYS} días.",
                remediation = "Busca una actualización del sistema e instálala si el fabricante la ofrece.",
            )
            else -> patchFinding(
                severity = Severity.HIGH,
                confidence = confidence,
                evidence = evidence,
                explanation = "El parche tiene $age días. Supera el umbral local de ${SecurityPolicy.PATCH_CRITICAL_DAYS} días.",
                remediation = "Instala la actualización de seguridad pendiente. Si el fabricante ya no publica parches, valora el riesgo de seguir usando ese sistema.",
            )
        }
    }
}

private fun patchFinding(
    severity: Severity,
    confidence: Confidence,
    evidence: String,
    explanation: String,
    remediation: String,
) = Finding(
    id = SecurityPatchRule.id,
    title = "Nivel del parche de seguridad",
    severity = severity,
    confidence = confidence,
    exposure = SecurityPatchRule.maxExposure,
    evidence = evidence,
    explanation = explanation,
    remediation = remediation,
    limitations = "La fecha la declara el fabricante. Lúmina no descarga boletines ni verifica cada CVE. Un parche reciente no descarta malware.",
)
