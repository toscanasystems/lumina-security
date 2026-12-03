package com.lumina.security.core.rules

import com.lumina.security.core.model.DeviceAdminSight
import com.lumina.security.core.model.DeviceSnapshot
import java.time.LocalDate
import java.time.ZoneOffset

internal fun epochUtc(isoDate: String): Long =
    LocalDate.parse(isoDate).atStartOfDay(ZoneOffset.UTC).toInstant().toEpochMilli()

internal fun testSnapshot(
    sdkInt: Int = 36,
    release: String = "16",
    securityPatch: String? = "2026-11-20",
    deviceSecure: Boolean? = true,
    developerOptionsEnabled: Boolean? = false,
    adbEnabled: Boolean? = false,
    adbWifiEnabled: Boolean? = false,
    vpnActive: Boolean? = false,
    userCertificateSubjects: List<String>? = emptyList(),
    accessibilityEnabled: Boolean? = false,
    accessibilityServices: List<String>? = emptyList(),
    notificationListeners: List<String>? = emptyList(),
    deviceAdmins: List<DeviceAdminSight>? = emptyList(),
    observedAt: String = "2026-12-03",
) = DeviceSnapshot(
    sdkInt = sdkInt,
    release = release,
    securityPatch = securityPatch,
    deviceSecure = deviceSecure,
    developerOptionsEnabled = developerOptionsEnabled,
    adbEnabled = adbEnabled,
    adbWifiEnabled = adbWifiEnabled,
    vpnActive = vpnActive,
    userCertificateSubjects = userCertificateSubjects,
    accessibilityEnabled = accessibilityEnabled,
    accessibilityServices = accessibilityServices,
    notificationListeners = notificationListeners,
    deviceAdmins = deviceAdmins,
    observedAtEpochMillis = epochUtc(observedAt),
)

internal fun worstSnapshot() = testSnapshot(
    sdkInt = 28,
    release = "9",
    securityPatch = "2020-01-01",
    deviceSecure = false,
    developerOptionsEnabled = true,
    adbEnabled = true,
    adbWifiEnabled = true,
    vpnActive = true,
    userCertificateSubjects = listOf("CN=Trabajo"),
    accessibilityEnabled = true,
    accessibilityServices = listOf("com.ejemplo/.Servicio"),
    notificationListeners = listOf("com.ejemplo.oyente"),
    deviceAdmins = listOf(
        DeviceAdminSight("com.ejemplo.admin", systemApp = false),
    ),
)
