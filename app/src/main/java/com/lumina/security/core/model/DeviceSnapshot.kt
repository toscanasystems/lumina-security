package com.lumina.security.core.model

/**
 * Hechos leídos del dispositivo. Las reglas no consultan Android: solo este snapshot.
 * Un null significa que la lectura falló o que el ajuste no existe, no que esté apagado.
 */
data class DeviceSnapshot(
    val sdkInt: Int,
    val release: String,
    val securityPatch: String?,
    val deviceSecure: Boolean?,
    val developerOptionsEnabled: Boolean?,
    val adbEnabled: Boolean?,
    val adbWifiEnabled: Boolean?,
    /** null si no se pudo leer. false: ninguna red visible usa transporte VPN. */
    val vpnActive: Boolean?,
    /**
     * Sujetos de los certificados de usuario. null si el almacén no se pudo abrir.
     * Lista vacía: la lectura funcionó y no hay certificados de usuario.
     */
    val userCertificateSubjects: List<String>?,
    /** null si no se pudo leer el interruptor general de accesibilidad. */
    val accessibilityEnabled: Boolean?,
    /**
     * Componentes guardados en ENABLED_ACCESSIBILITY_SERVICES.
     * null si la lectura falló. Lista vacía: el ajuste vino vacío.
     */
    val accessibilityServices: List<String>?,
    val observedAtEpochMillis: Long,
)
