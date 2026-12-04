package com.lumina.security.core.report

import com.lumina.security.core.model.CheckId
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SettingsTargetsTest {
    @Test
    fun knownScreensProduceTheirIntent() {
        assertTarget(CheckId.SECURE_LOCK, "Abrir ajustes de bloqueo", "android.app.action.SET_NEW_PASSWORD")
        assertTarget(
            CheckId.DEVELOPER_OPTIONS,
            "Abrir opciones de desarrollador",
            "android.settings.APPLICATION_DEVELOPMENT_SETTINGS",
        )
        assertTarget(
            CheckId.ADB_DEBUGGING,
            "Abrir opciones de desarrollador",
            "android.settings.APPLICATION_DEVELOPMENT_SETTINGS",
        )
        assertTarget(
            CheckId.DEVELOPER_WIRELESS_DEBUG,
            "Abrir opciones de desarrollador",
            "android.settings.APPLICATION_DEVELOPMENT_SETTINGS",
        )
        assertTarget(
            CheckId.ACCESSIBILITY_SERVICES,
            "Abrir ajustes de accesibilidad",
            "android.settings.ACCESSIBILITY_SETTINGS",
        )
        assertTarget(
            CheckId.DEVICE_ADMINS,
            "Abrir administradores del dispositivo",
            "android.settings.DEVICE_ADMIN_SETTINGS",
        )
        assertTarget(CheckId.VPN, "Abrir ajustes de VPN", "android.settings.VPN_SETTINGS")
        assertTarget(
            CheckId.NOTIFICATION_LISTENERS,
            "Abrir acceso a notificaciones",
            "android.settings.ACTION_NOTIFICATION_LISTENER_SETTINGS",
        )
    }

    @Test
    fun checksWithoutASettingsScreenProduceNoIntent() {
        listOf(
            CheckId.ANDROID_VERSION,
            CheckId.SECURITY_PATCH,
            CheckId.USER_CERTIFICATES,
            CheckId.VPN_WITH_USER_CERTIFICATE,
        ).forEach { id ->
            assertNull(SettingsTargets.forId(id))
        }
    }

    private fun assertTarget(id: String, label: String, action: String) {
        val target = SettingsTargets.forId(id)
        assertEquals(label, target?.label)
        assertEquals(action, target?.intentAction)
        assertFalse(label.equals("Corregir", ignoreCase = true))
        assertTrue(label.startsWith("Abrir "))
    }
}
