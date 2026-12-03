package com.lumina.security.core.history

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Finding

/**
 * Valor leído que sí puede quedar en el historial.
 * Nunca incluye un nombre de paquete ni el sujeto de un certificado.
 */
object HistoryReadValue {
    private val packageName = Regex(
        """\b[a-z][a-z0-9_]*(?:\.[a-z][a-z0-9_]*)+(?:/[^\s,;)]+)?""",
    )

    fun from(finding: Finding): String {
        val raw = when (finding.id) {
            CheckId.NOTIFICATION_LISTENERS -> listeners(finding.evidence)
            CheckId.DEVICE_ADMINS -> admins(finding.evidence)
            CheckId.ACCESSIBILITY_SERVICES -> finding.evidence.substringBefore(" Nombres:").trim()
            CheckId.USER_CERTIFICATES -> certificates(finding.evidence)
            else -> finding.evidence
        }
        val redacted = packageName.replace(raw, "").replace(Regex("\\s{2,}"), " ").trim()
        return redacted.ifBlank { "Valor leído sin nombres." }.take(MAX_LENGTH)
    }

    private fun listeners(evidence: String): String = when (evidence) {
        "Suscriptores: no leídos." -> "Oyentes: no leídos"
        "Suscriptores: ninguno." -> "0 oyentes"
        else -> {
            val body = evidence.removePrefix("Suscriptores: ").removeSuffix(".")
            if (!evidence.startsWith("Suscriptores: ") || !evidence.endsWith(".")) {
                "Oyentes: conteo no disponible"
            } else {
                val count = body.split(", ").count { it.isNotBlank() }
                countPhrase(count, "oyente", "oyentes")
            }
        }
    }

    private fun admins(evidence: String): String = when {
        evidence == "Administradores: no leídos." -> "Administradores: no leídos"
        evidence == "Administradores: ninguno." -> "0 administradores"
        !evidence.startsWith("Administradores: ") || !evidence.endsWith(".") ->
            "Administradores: conteo no disponible"
        else -> {
            val body = evidence.removePrefix("Administradores: ").removeSuffix(".")
            var system = 0
            var other = 0
            var unknown = 0
            body.split(", ").forEach { part ->
                when {
                    part.endsWith("(de sistema)") -> system++
                    part.endsWith("(no es de sistema)") -> other++
                    else -> unknown++
                }
            }
            val parts = ArrayList<String>(3)
            if (other > 0) parts += countPhrase(other, "administrador no de sistema", "administradores no de sistema")
            if (unknown > 0) {
                parts += countPhrase(unknown, "administrador sin marca de sistema", "administradores sin marca de sistema")
            }
            if (system > 0) parts += countPhrase(system, "administrador de sistema", "administradores de sistema")
            parts.joinToString(", ").ifBlank { "Administradores: conteo no disponible" }
        }
    }

    private fun certificates(evidence: String): String {
        val count = Regex("""AndroidCAStore: (\d+)""").find(evidence)?.groupValues?.get(1)
        return when {
            count != null -> "Certificados de usuario en AndroidCAStore: $count."
            evidence.contains("no se pudo abrir") -> "AndroidCAStore no se pudo abrir."
            else -> "Certificados de usuario: sujetos no guardados."
        }
    }

    private fun countPhrase(count: Int, one: String, many: String): String =
        if (count == 1) "1 $one" else "$count $many"

    private const val MAX_LENGTH = 240
}
