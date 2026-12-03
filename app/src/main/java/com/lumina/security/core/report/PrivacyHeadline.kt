package com.lumina.security.core.report

import com.lumina.security.core.history.HistoryReadValue
import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Finding

/**
 * Frase del hecho, antes de la puntuación.
 * Sale de los conteos del historial. No nombra paquetes.
 */
object PrivacyHeadline {
    const val NONE =
        "Ninguna aplicación revisada puede ver tus notificaciones ni administrar el teléfono."

    const val UNREAD = "No se pudo comprobar quién puede verte."

    fun fromFindings(findings: List<Finding>): String {
        val listeners = findings.firstOrNull { it.id == CheckId.NOTIFICATION_LISTENERS }
        val admins = findings.firstOrNull { it.id == CheckId.DEVICE_ADMINS }
        return sentence(listenerCount(valueOf(listeners)), adminCount(valueOf(admins)))
    }

    fun sentence(listeners: Int?, admins: Int?): String {
        val listenersKnown = listeners != null && listeners > 0
        val adminsKnown = admins != null && admins > 0
        if (!listenersKnown && !adminsKnown && (listeners == null || admins == null)) return UNREAD
        if (listeners == 0 && admins == 0) return NONE
        val parts = ArrayList<String>(3)
        if (listenersKnown) parts += listenersPhrase(listeners)
        if (adminsKnown) parts += adminsPhrase(admins, first = parts.isEmpty())
        if (listeners == null || admins == null) parts += UNREAD
        return parts.joinToString(" ")
    }

    private fun valueOf(finding: Finding?): String? {
        if (finding == null) return null
        if (finding.evidence == ScanReport.MISSING_READ_VALUE) return null
        val evidence = finding.evidence
        val rawRule = evidence.startsWith("Suscriptores:") ||
            (evidence.startsWith("Administradores:") && evidence.endsWith("."))
        return if (rawRule) HistoryReadValue.from(finding) else evidence
    }

    private fun listenerCount(value: String?): Int? {
        if (value == null) return null
        if (value == "Oyentes: no leídos" || value == "Oyentes: conteo no disponible") return null
        val match = Regex("""^(\d+) oyentes?$""").find(value) ?: return null
        return match.groupValues[1].toInt()
    }

    private fun adminCount(value: String?): Int? {
        if (value == null) return null
        if (value == "Administradores: no leídos" || value == "Administradores: conteo no disponible") return null
        if (value == "0 administradores") return 0
        val other = phraseCount(value, "administrador no de sistema", "administradores no de sistema")
        val unmarked = phraseCount(value, "administrador sin marca de sistema", "administradores sin marca de sistema")
        val system = phraseCount(value, "administrador de sistema", "administradores de sistema")
        if (other == 0 && unmarked == 0 && system == 0) return null
        return other + unmarked
    }

    private fun phraseCount(text: String, singular: String, plural: String): Int {
        val one = Regex("""(\d+) $singular""").find(text)?.groupValues?.get(1)?.toInt() ?: 0
        val many = Regex("""(\d+) $plural""").find(text)?.groupValues?.get(1)?.toInt() ?: 0
        return one + many
    }

    private fun listenersPhrase(count: Int): String = if (count == 1) {
        "1 aplicación puede leer tus notificaciones."
    } else {
        "$count aplicaciones pueden leer tus notificaciones."
    }

    private fun adminsPhrase(count: Int, first: Boolean): String = when {
        first && count == 1 -> "1 aplicación puede administrar el teléfono."
        first -> "$count aplicaciones pueden administrar el teléfono."
        count == 1 -> "1 puede administrar el teléfono."
        else -> "$count pueden administrar el teléfono."
    }
}
