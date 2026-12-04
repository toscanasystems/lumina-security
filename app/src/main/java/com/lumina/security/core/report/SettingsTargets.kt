package com.lumina.security.core.report

import com.lumina.security.core.model.CheckId

/**
 * Pantallas de ajustes que Android expone como intent público.
 * Si no hay una, el hallazgo no lleva botón.
 */
data class SettingsTarget(
    val label: String,
    val intentAction: String,
)

object SettingsTargets {
    private const val DEVELOPER = "android.settings.APPLICATION_DEVELOPMENT_SETTINGS"

    fun forId(id: String): SettingsTarget? = when (id) {
        CheckId.SECURE_LOCK -> SettingsTarget(
            label = "Abrir ajustes de bloqueo",
            intentAction = "android.app.action.SET_NEW_PASSWORD",
        )
        CheckId.DEVELOPER_OPTIONS,
        CheckId.ADB_DEBUGGING,
        CheckId.DEVELOPER_WIRELESS_DEBUG,
        -> SettingsTarget(
            label = "Abrir opciones de desarrollador",
            intentAction = DEVELOPER,
        )
        CheckId.ACCESSIBILITY_SERVICES -> SettingsTarget(
            label = "Abrir ajustes de accesibilidad",
            intentAction = "android.settings.ACCESSIBILITY_SETTINGS",
        )
        CheckId.DEVICE_ADMINS -> SettingsTarget(
            label = "Abrir administradores del dispositivo",
            intentAction = "android.settings.DEVICE_ADMIN_SETTINGS",
        )
        CheckId.VPN -> SettingsTarget(
            label = "Abrir ajustes de VPN",
            intentAction = "android.settings.VPN_SETTINGS",
        )
        CheckId.NOTIFICATION_LISTENERS -> SettingsTarget(
            label = "Abrir acceso a notificaciones",
            intentAction = "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS",
        )
        else -> null
    }
}
