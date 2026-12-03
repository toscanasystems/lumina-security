package com.lumina.security.data.local

import android.app.KeyguardManager
import android.app.admin.DevicePolicyManager
import android.content.ComponentName
import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Build
import android.provider.Settings
import com.lumina.security.core.model.DeviceAdminSight
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.domain.DeviceSnapshotSource
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.cert.X509Certificate

/**
 * Lee ajustes que el sistema expone sin permiso peligroso.
 * No abre mensajes, cámara, micrófono, contactos ni ubicación.
 * ACCESS_NETWORK_STATE, permiso normal, solo sirve para ver el transporte VPN.
 */
class AndroidDeviceSnapshotSource(
    private val context: Context,
    private val nowMillis: () -> Long = System::currentTimeMillis,
) : DeviceSnapshotSource {
    override fun read(): DeviceSnapshot {
        return DeviceSnapshot(
            sdkInt = Build.VERSION.SDK_INT,
            release = Build.VERSION.RELEASE.orEmpty().ifBlank { "desconocida" },
            securityPatch = Build.VERSION.SECURITY_PATCH?.takeIf { it.isNotBlank() },
            deviceSecure = readDeviceSecure(),
            developerOptionsEnabled = readGlobalFlag(Settings.Global.DEVELOPMENT_SETTINGS_ENABLED),
            adbEnabled = readGlobalFlag(Settings.Global.ADB_ENABLED),
            adbWifiEnabled = readAdbWifi(),
            vpnActive = readVpnActive(),
            userCertificateSubjects = readUserCertificateSubjects(),
            accessibilityEnabled = readSecureFlag(Settings.Secure.ACCESSIBILITY_ENABLED),
            accessibilityServices = readAccessibilityServices(),
            notificationListeners = readNotificationListeners(),
            deviceAdmins = readDeviceAdmins(),
            observedAtEpochMillis = nowMillis(),
        )
    }

    private fun readDeviceSecure(): Boolean? = try {
        val keyguard = context.getSystemService(KeyguardManager::class.java) ?: return null
        keyguard.isDeviceSecure
    } catch (_: RuntimeException) {
        null
    }

    private fun readAdbWifi(): Boolean? {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.R) return null
        // The platform jar does not expose Settings.Global.ADB_WIFI_ENABLED.
        // The setting key itself has been stable since Android 11.
        return readGlobalFlag("adb_wifi_enabled")
    }

    private fun readVpnActive(): Boolean? = try {
        val connectivity = context.getSystemService(ConnectivityManager::class.java) ?: return null
        val network = connectivity.activeNetwork ?: return false
        connectivity.getNetworkCapabilities(network)
            ?.hasTransport(NetworkCapabilities.TRANSPORT_VPN) == true
    } catch (_: SecurityException) {
        null
    } catch (_: RuntimeException) {
        null
    }

    private fun readUserCertificateSubjects(): List<String>? = try {
        val keyStore = KeyStore.getInstance("AndroidCAStore")
        keyStore.load(null, null)
        val subjects = mutableListOf<String>()
        val aliases = keyStore.aliases()
        while (aliases.hasMoreElements()) {
            val alias = aliases.nextElement()
            if (!alias.startsWith("user:")) continue
            val subject = (keyStore.getCertificate(alias) as? X509Certificate)
                ?.subjectX500Principal
                ?.name
                ?: alias.removePrefix("user:")
            subjects.add(subject)
        }
        subjects.sorted()
    } catch (_: GeneralSecurityException) {
        null
    } catch (_: IOException) {
        null
    } catch (_: RuntimeException) {
        null
    }

    private fun readAccessibilityServices(): List<String>? = try {
        val raw = Settings.Secure.getString(
            context.contentResolver,
            Settings.Secure.ENABLED_ACCESSIBILITY_SERVICES,
        )
        raw.orEmpty()
            .split(':')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .distinct()
            .sorted()
    } catch (_: SecurityException) {
        null
    }

    private fun readNotificationListeners(): List<String>? = try {
        // The platform jar does not expose Settings.Secure.ENABLED_NOTIFICATION_LISTENERS.
        // The setting key has been stable since the listener API.
        val raw = Settings.Secure.getString(
            context.contentResolver,
            "enabled_notification_listeners",
        )
        raw.orEmpty()
            .split(':')
            .map { it.trim() }
            .filter { it.isNotEmpty() }
            .map { token ->
                ComponentName.unflattenFromString(token)?.packageName ?: token
            }
            .distinct()
            .sorted()
    } catch (_: SecurityException) {
        null
    }

    private fun readDeviceAdmins(): List<DeviceAdminSight>? = try {
        val manager = context.getSystemService(DevicePolicyManager::class.java) ?: return null
        val active = manager.activeAdmins ?: return emptyList()
        active.map { component ->
            DeviceAdminSight(
                packageName = component.packageName,
                systemApp = systemAppOrNull(component.packageName),
            )
        }.distinctBy { it.packageName }.sortedBy { it.packageName }
    } catch (_: SecurityException) {
        null
    } catch (_: RuntimeException) {
        null
    }

    private fun systemAppOrNull(packageName: String): Boolean? = try {
        val info = context.packageManager.getApplicationInfo(packageName, 0)
        (info.flags and ApplicationInfo.FLAG_SYSTEM) != 0
    } catch (_: PackageManager.NameNotFoundException) {
        null
    } catch (_: SecurityException) {
        null
    }

    private fun readGlobalFlag(key: String): Boolean? = readIntFlag { resolver ->
        Settings.Global.getInt(resolver, key)
    }

    private fun readSecureFlag(key: String): Boolean? = readIntFlag { resolver ->
        Settings.Secure.getInt(resolver, key)
    }

    private fun readIntFlag(read: (android.content.ContentResolver) -> Int): Boolean? = try {
        read(context.contentResolver) == 1
    } catch (_: Settings.SettingNotFoundException) {
        null
    } catch (_: SecurityException) {
        null
    }
}
