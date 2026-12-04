package com.lumina.security.core.rules

object SecurityRules {
    val defaults: List<SecurityRule> = listOf(
        NotificationListenersRule,
        DeviceAdminsRule,
        AndroidVersionRule,
        SecurityPatchRule,
        SecureLockRule,
        DeveloperOptionsRule,
        AdbDebuggingRule,
        VpnRule,
        UserCertificatesRule,
        VpnWithUserCertificateRule,
        AccessibilityServicesRule,
        DeveloperWirelessDebugRule,
    )

    /** Suma de los techos declarados en cada regla. Cambia solo si cambia esa declaración. */
    val theoreticalMaximum: Int = defaults.sumOf { it.ceiling().points() }
}
