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
    /**
     * Paquetes registrados como NotificationListenerService activo.
     * null si la lista no se pudo leer. Vacía: la lectura funcionó y no hay ninguno.
     */
    val notificationListeners: List<String>?,
    /**
     * Administradores activos del dispositivo.
     * null si la lista no se pudo leer. Vacía: la lectura funcionó y no hay ninguno.
     */
    val deviceAdmins: List<DeviceAdminSight>?,
    val observedAtEpochMillis: Long,
)

/**
 * Un administrador activo. [systemApp] es null cuando el sistema no dejó ver
 * si el paquete es de sistema. Eso no se cuenta como de sistema.
 */
data class DeviceAdminSight(
    val packageName: String,
    val systemApp: Boolean?,
)
