package com.lumina.security.core.apps

/**
 * Lista informativa de aplicaciones visibles. No es una regla y no aporta puntos.
 * Los nombres se quedan en la pantalla: el historial no recibe este modelo.
 */
data class AppSight(
    val packageName: String,
    val label: String,
    val installerPackage: String?,
    val tags: Set<AppTag>,
    val firstInstallTime: Long,
    val lastUpdateTime: Long,
    val systemApp: Boolean,
    val launchable: Boolean = true,
    val grantedRisk: Set<RiskPermission>,
    val versionName: String = "",
    val versionCode: Long = 0L,
)

enum class AppTag {
    SYSTEM,
    STORE,
    USER,
    SELF,
    ;

    fun label(): String = when (this) {
        SYSTEM -> "Sistema"
        STORE -> "Tienda"
        USER -> "Usuario"
        SELF -> "Esta aplicación"
    }
}

enum class RiskPermission {
    CAMERA,
    MICROPHONE,
    LOCATION,
    CONTACTS,
    SMS,
    PHONE,
    NOTIFICATIONS,
    ;

    fun label(): String = when (this) {
        CAMERA -> "Cámara"
        MICROPHONE -> "Micrófono"
        LOCATION -> "Ubicación"
        CONTACTS -> "Contactos"
        SMS -> "SMS"
        PHONE -> "Teléfono"
        NOTIFICATIONS -> "Notificaciones"
    }
}

sealed class AppListRow {
    data object RecentHeading : AppListRow()

    data object OlderHeading : AppListRow()

    data class Entry(val app: AppSight) : AppListRow()
}

enum class AppListFilter {
    ALL,
    SYSTEM,
    STORE,
    USER,
    ;

    fun label(): String = when (this) {
        ALL -> "Todas"
        SYSTEM -> "Sistema"
        STORE -> "Tienda"
        USER -> "Usuario"
    }
}

object AppInventory {
    const val VISIBILITY_NOTE =
        "Lúmina ve las aplicaciones con icono de inicio. Una aplicación oculta no aparece aquí."

    const val RECENT_INSTALL_DAYS = 30

    const val RECENT_HEADING = "Instaladas en los últimos 30 días"

    const val OLDER_HEADING = "Instaladas hace más de 30 días"

    val defaultFilter = AppListFilter.USER

    val filterOrder = listOf(
        AppListFilter.USER,
        AppListFilter.STORE,
        AppListFilter.SYSTEM,
        AppListFilter.ALL,
    )

    private const val DAY_MILLIS = 24L * 60L * 60L * 1000L

    private val yourStores = setOf(
        "com.android.vending",
        "com.sec.android.app.samsungapps",
        "com.amazon.venezia",
        "com.huawei.appmarket",
        "com.xiaomi.mipicks",
        "com.heytap.market",
        "com.oppo.market",
        "com.bbk.appstore",
        "com.vivo.appstore",
    )

    private val sideloadInstallers = setOf(
        "com.android.shell",
        "com.android.packageinstaller",
        "com.google.android.packageinstaller",
        "com.samsung.android.packageinstaller",
        "com.google.android.apps.nbu.files",
        "com.sec.android.app.myfiles",
        "com.android.chrome",
        "com.sec.android.app.sbrowser",
        "com.android.providers.downloads",
        "com.google.android.documentsui",
    )

    private val riskByPermission = mapOf(
        "android.permission.CAMERA" to RiskPermission.CAMERA,
        "android.permission.RECORD_AUDIO" to RiskPermission.MICROPHONE,
        "android.permission.ACCESS_FINE_LOCATION" to RiskPermission.LOCATION,
        "android.permission.ACCESS_COARSE_LOCATION" to RiskPermission.LOCATION,
        "android.permission.ACCESS_BACKGROUND_LOCATION" to RiskPermission.LOCATION,
        "android.permission.READ_CONTACTS" to RiskPermission.CONTACTS,
        "android.permission.WRITE_CONTACTS" to RiskPermission.CONTACTS,
        "android.permission.GET_ACCOUNTS" to RiskPermission.CONTACTS,
        "android.permission.SEND_SMS" to RiskPermission.SMS,
        "android.permission.RECEIVE_SMS" to RiskPermission.SMS,
        "android.permission.READ_SMS" to RiskPermission.SMS,
        "android.permission.RECEIVE_WAP_PUSH" to RiskPermission.SMS,
        "android.permission.RECEIVE_MMS" to RiskPermission.SMS,
        "android.permission.READ_PHONE_STATE" to RiskPermission.PHONE,
        "android.permission.READ_PHONE_NUMBERS" to RiskPermission.PHONE,
        "android.permission.CALL_PHONE" to RiskPermission.PHONE,
        "android.permission.ANSWER_PHONE_CALLS" to RiskPermission.PHONE,
        "android.permission.READ_CALL_LOG" to RiskPermission.PHONE,
        "android.permission.WRITE_CALL_LOG" to RiskPermission.PHONE,
        "android.permission.ADD_VOICEMAIL" to RiskPermission.PHONE,
        "android.permission.USE_SIP" to RiskPermission.PHONE,
        "android.permission.PROCESS_OUTGOING_CALLS" to RiskPermission.PHONE,
        "android.permission.POST_NOTIFICATIONS" to RiskPermission.NOTIFICATIONS,
    )

    private val packageName = Regex("""[a-zA-Z][a-zA-Z0-9_]*(\.[a-zA-Z][a-zA-Z0-9_]*)+""")

    fun tagsOf(
        packageName: String,
        systemApp: Boolean,
        installerPackage: String?,
        selfPackage: String,
    ): Set<AppTag> {
        if (packageName == selfPackage) return setOf(AppTag.SELF)
        val tags = linkedSetOf<AppTag>()
        if (systemApp) tags += AppTag.SYSTEM else tags += AppTag.USER
        val installer = installerPackage?.trim().orEmpty()
        val fromStore = installer.isNotEmpty() && installer !in sideloadInstallers && installer in yourStores
        if (fromStore || packageName in yourStores) tags += AppTag.STORE
        return tags
    }

    /** Un permiso en una app de sistema no se marca. En una app de usuario, sí se lista. */
    fun markedAsRisk(app: AppSight): Boolean =
        AppTag.USER in app.tags && app.grantedRisk.isNotEmpty()

    /** Etiquetas de grupo, una por permiso concedido. No es un recuento. */
    fun permissionGroups(app: AppSight): List<String> =
        app.grantedRisk.map { it.label() }.sorted()

    fun permissionLine(app: AppSight): String {
        val groups = permissionGroups(app)
        if (groups.isEmpty()) return "Permisos concedidos: ninguno"
        return "Permisos concedidos: ${groups.joinToString(", ")}"
    }

    fun grantedRisk(grantedPermissions: List<String>): Set<RiskPermission> =
        grantedPermissions.mapNotNull { riskByPermission[it] }.toSet()

    fun ordered(apps: List<AppSight>): List<AppSight> =
        apps.sortedWith(
            compareBy<AppSight> { AppTag.SELF in it.tags }
                .thenByDescending { it.lastUpdateTime }
                .thenBy { it.label.lowercase() }
                .thenBy { it.packageName },
        )

    /**
     * Las de los últimos [RECENT_INSTALL_DAYS] días van primero, por última
     * actualización descendente. Después el separador y el resto, con el mismo orden.
     * Con [recentOnly] solo van las recientes, sin separador.
     */
    fun rows(
        apps: List<AppSight>,
        nowMillis: Long,
        recentOnly: Boolean,
    ): List<AppListRow> {
        val ordered = ordered(apps)
        val recentNames = installedSince(ordered, nowMillis).map { it.packageName }.toSet()
        val recent = ordered.filter { it.packageName in recentNames }
        val older = ordered.filter { it.packageName !in recentNames }
        if (recentOnly) return recent.map { AppListRow.Entry(it) }
        return buildList {
            if (recent.isNotEmpty()) {
                add(AppListRow.RecentHeading)
                recent.forEach { add(AppListRow.Entry(it)) }
            }
            if (older.isNotEmpty()) {
                add(AppListRow.OlderHeading)
                older.forEach { add(AppListRow.Entry(it)) }
            }
        }
    }

    fun installedSince(
        apps: List<AppSight>,
        nowMillis: Long,
        days: Int = RECENT_INSTALL_DAYS,
    ): List<AppSight> {
        val cutoff = nowMillis - days * DAY_MILLIS
        return apps.filter { it.firstInstallTime >= cutoff }
    }

    fun apply(apps: List<AppSight>, filter: AppListFilter): List<AppSight> = when (filter) {
        AppListFilter.ALL -> apps.filter { AppTag.SELF !in it.tags }
        AppListFilter.SYSTEM -> apps.filter { AppTag.SYSTEM in it.tags }
        AppListFilter.STORE -> apps.filter { AppTag.STORE in it.tags }
        AppListFilter.USER -> apps.filter { AppTag.USER in it.tags }
    }

    fun self(apps: List<AppSight>): List<AppSight> = apps.filter { AppTag.SELF in it.tags }

    /**
     * Todas cuenta cada app una vez y deja fuera «Esta aplicación».
     * Sistema y Usuario no se solapan: cada app es una de las dos.
     * Tienda sí se solapa con cualquiera de las dos, así que no se suma a Todas.
     * Sistema + Usuario = Todas.
     */
    fun count(apps: List<AppSight>, filter: AppListFilter): Int = apply(apps, filter).size

    fun packagesInEvidence(evidence: String): List<String> =
        packageName.findAll(evidence).map { it.value }.distinct().toList()
}
