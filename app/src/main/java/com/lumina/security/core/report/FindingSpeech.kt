package com.lumina.security.core.report

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.model.needsAttention

enum class FindingStatus(
    val label: String,
    val background: Long,
    val foreground: Long,
) {
    ATTENTION("Pide atención", 0xFF8C1D18, 0xFFFFFFFF),
    REVIEW("Conviene revisar", 0xFF5C3B00, 0xFFFFF8E7),
    CLEAR("Sin problema", 0xFF0A4F49, 0xFFFFFFFF),
    UNREAD("No se pudo leer", 0xFF3A3A3E, 0xFFFFFFFF),
}

fun contrastRatio(foreground: Long, background: Long): Double {
    val lighter = maxOf(relativeLuminance(foreground), relativeLuminance(background))
    val darker = minOf(relativeLuminance(foreground), relativeLuminance(background))
    return (lighter + 0.05) / (darker + 0.05)
}

private fun relativeLuminance(color: Long): Double {
    fun channel(value: Int): Double {
        val s = value / 255.0
        return if (s <= 0.03928) s / 12.92 else Math.pow((s + 0.055) / 1.055, 2.4)
    }
    val red = channel(((color shr 16) and 0xFF).toInt())
    val green = channel(((color shr 8) and 0xFF).toInt())
    val blue = channel((color and 0xFF).toInt())
    return 0.2126 * red + 0.7152 * green + 0.0722 * blue
}

/** Un bloque sin elementos no lleva encabezado. */
fun visibleHeading(title: String, count: Int): String? = if (count <= 0) null else title

data class FindingSpeech(
    val status: FindingStatus,
    val found: String,
    val why: String,
    val action: String,
) {
    fun screenText(title: String): String = listOf(status.label, title, found, why, action).joinToString("\n")
}

object FindingSpeechBuilder {
    fun of(finding: Finding): FindingSpeech = FindingSpeech(
        status = statusOf(finding),
        found = found(finding),
        why = why(finding.id),
        action = action(finding),
    )

    fun statusOf(finding: Finding): FindingStatus = when {
        finding.confidence == Confidence.LOW -> FindingStatus.UNREAD
        finding.needsAttention() -> FindingStatus.ATTENTION
        finding.severity == Severity.INFO -> FindingStatus.REVIEW
        else -> FindingStatus.CLEAR
    }

    fun why(id: String): String = when (id) {
        CheckId.NOTIFICATION_LISTENERS ->
            "Quien está suscrito puede leer el texto de tus notificaciones."
        CheckId.DEVICE_ADMINS ->
            "Un administrador puede imponer reglas al teléfono entero."
        CheckId.VPN_WITH_USER_CERTIFICATE ->
            "Juntas, una VPN y un certificado de usuario pueden leer tráfico cifrado."
        CheckId.ANDROID_VERSION ->
            "Una versión antigua recibe menos correcciones del fabricante."
        CheckId.SECURITY_PATCH ->
            "El parche es la fecha de las correcciones de seguridad del sistema."
        CheckId.SECURE_LOCK ->
            "Sin bloqueo, cualquiera con el teléfono en la mano lo abre."
        CheckId.DEVELOPER_OPTIONS ->
            "Ese interruptor abre el menú donde se enciende la depuración."
        CheckId.ADB_DEBUGGING ->
            "Un canal de depuración activo deja entrar a un equipo ya autorizado."
        CheckId.VPN ->
            "Si la red activa es una VPN, el tráfico sale por ese túnel."
        CheckId.USER_CERTIFICATES ->
            "Un certificado de usuario puede servir para leer tráfico de apps que confían en él."
        CheckId.ACCESSIBILITY_SERVICES ->
            "Un servicio de accesibilidad puede ver la pantalla y hacer toques."
        CheckId.DEVELOPER_WIRELESS_DEBUG ->
            "Con el menú de desarrollador abierto, la depuración inalámbrica es un canal sin cable."
        else -> "Esta comprobación no tiene una explicación propia."
    }

    private fun found(finding: Finding): String = when (finding.id) {
        CheckId.DEVELOPER_OPTIONS -> when {
            finding.evidence.contains("= 1") -> "Opciones de desarrollador: activadas."
            finding.evidence.contains("= 0") -> "Opciones de desarrollador: desactivadas."
            else -> "Opciones de desarrollador: no se pudo leer."
        }
        CheckId.SECURE_LOCK -> when {
            finding.evidence.contains("= true") -> "Bloqueo de pantalla: activo."
            finding.evidence.contains("= false") -> "Bloqueo de pantalla: sin PIN, patrón ni contraseña."
            else -> "Bloqueo de pantalla: no se pudo leer."
        }
        CheckId.SECURITY_PATCH -> when {
            finding.evidence.startsWith("Parche de seguridad:") ->
                "Parche de seguridad: ${finding.evidence.substringAfter(":").substringBefore(".").trim()}."
            finding.evidence.startsWith("Valor recibido:") ->
                "Parche de seguridad: ${finding.evidence.substringAfter(":").substringBefore(".").trim()}."
            else -> "Parche de seguridad: no disponible."
        }
        CheckId.ANDROID_VERSION -> finding.evidence.trim().ensurePeriod()
        CheckId.ADB_DEBUGGING -> finding.evidence
            .replace(" (ADB_ENABLED)", "")
            .replace(" (ADB_WIFI_ENABLED)", "")
            .trim()
            .ensurePeriod()
        CheckId.NOTIFICATION_LISTENERS ->
            "Aplicaciones suscritas a notificaciones: ${after(finding.evidence, "Suscriptores:")}."
        CheckId.DEVICE_ADMINS ->
            "Administradores activos: ${after(finding.evidence, "Administradores:")}."
        CheckId.USER_CERTIFICATES -> when {
            finding.evidence.contains("no se pudo abrir") -> "Certificados de usuario: no se pudo leer el almacén."
            else -> {
                val count = Regex("""(\d+)""").find(finding.evidence)?.value ?: "no leído"
                val subjects = finding.evidence.substringAfter("Sujetos:", "").trim().removeSuffix(".")
                if (subjects.isBlank()) "Certificados de usuario: $count."
                else "Certificados de usuario: $count. Sujetos: $subjects."
            }
        }
        else -> finding.evidence.trim().ensurePeriod()
    }

    private fun action(finding: Finding): String {
        val stock = firstSentence(finding.remediation)
        if (stock != "No hace falta cambiar este ajuste por este resultado.") return stock
        return when (finding.id) {
            CheckId.NOTIFICATION_LISTENERS ->
                "Deja el acceso a notificaciones como está: no hay aplicaciones registradas."
            CheckId.DEVICE_ADMINS ->
                "No quites administradores: la lista leída no tiene ninguno."
            else -> stock
        }
    }

    private fun after(evidence: String, label: String): String =
        evidence.substringAfter(label).trim().removeSuffix(".")

    private fun firstSentence(text: String): String {
        val trimmed = text.trim()
        val end = trimmed.indexOfAny(charArrayOf('.', '!', '?'))
        if (end < 0) return trimmed
        return trimmed.substring(0, end + 1)
    }

    private fun String.ensurePeriod(): String = if (endsWith(".")) this else "$this."
}
