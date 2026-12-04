package com.lumina.security.core.report

import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.apps.AppListFilter
import com.lumina.security.core.apps.AppSight
import com.lumina.security.core.apps.AppTag
import com.lumina.security.core.model.DeviceSnapshot
import java.time.Instant
import java.time.ZoneOffset

/**
 * JSON para llevar a un análisis forense externo.
 * No puntúa, no lee historial y no incluye rutas ni identificadores del teléfono.
 */
object ForensicReport {
    const val HEADER =
        "Este informe sirve para el análisis forense externo con herramientas como MVT de Amnesty International. No confirma ni descarta una infección."

    const val USE =
        "El arreglo packages usa los campos que MVT lee en packages.json: name, installer, system y third_party. " +
            "version_name y version_code van junto a cada paquete porque esta app puede leerlos; el módulo actual de MVT no los exige. " +
            "Para compararlo con indicadores, extrae packages y guárdalo como packages.json dentro de una carpeta, luego ejecuta mvt-android check-androidqf sobre esa carpeta. " +
            "Si no hay instalador, installer vale la cadena null, que es lo que MVT compara. " +
            "Este archivo no es una adquisición AndroidQF: no trae rutas, hashes ni copias de APK. No confirma ni descarta una infección."

    const val LIMITS =
        "No incluye contenido de mensajes, contactos ni ubicación, ni rutas del almacenamiento, ni identificadores del teléfono."

    data class Input(
        val appVersion: String,
        val generatedAtEpochMillis: Long,
        val apps: List<AppSight>,
        val snapshot: DeviceSnapshot,
    )

    fun fileName(generatedAtEpochMillis: Long): String = "lumina-forense-${date(generatedAtEpochMillis)}.json"

    fun render(input: Input): String {
        val packages = AppInventory.apply(input.apps, AppListFilter.USER)
            .sortedBy { it.packageName }
            .map { packageRecord(it) }
        val snapshot = input.snapshot
        val root = linkedMapOf<String, Any?>(
            "header" to HEADER,
            "uso" to USE,
            "limits" to LIMITS,
            "scope" to AppInventory.VISIBILITY_NOTE,
            "lumina_version" to input.appVersion,
            "generated_at" to instant(input.generatedAtEpochMillis),
            "packages" to packages,
            "configuration" to linkedMapOf(
                "security_patch" to snapshot.securityPatch,
                "device_secure" to snapshot.deviceSecure,
                "developer_options_enabled" to snapshot.developerOptionsEnabled,
                "adb_enabled" to snapshot.adbEnabled,
                "adb_wifi_enabled" to snapshot.adbWifiEnabled,
                "accessibility_enabled" to snapshot.accessibilityEnabled,
                "accessibility_services" to snapshot.accessibilityServices,
                "device_admins" to snapshot.deviceAdmins?.map { admin ->
                    linkedMapOf(
                        "package_name" to admin.packageName,
                        "system_app" to admin.systemApp,
                    )
                },
                "user_certificate_subjects" to snapshot.userCertificateSubjects,
            ),
        )
        return renderValue(root, 0) + "\n"
    }

    private fun packageRecord(app: AppSight): Map<String, Any?> = linkedMapOf(
        "name" to app.packageName,
        "version_name" to app.versionName,
        "version_code" to app.versionCode,
        "installer" to installerToken(app.installerPackage),
        "system" to false,
        "third_party" to true,
        "first_install_time" to instantOrNull(app.firstInstallTime),
        "last_update_time" to instantOrNull(app.lastUpdateTime),
        "categories" to listOf(AppTag.SYSTEM, AppTag.STORE, AppTag.USER)
            .filter { it in app.tags }
            .map { it.label() },
        "granted_permission_groups" to AppInventory.permissionGroups(app),
    )

    /** MVT compara el instalador ausente con la cadena null que devuelve `pm`. */
    private fun installerToken(installer: String?): String =
        installer?.trim()?.takeIf { it.isNotEmpty() } ?: "null"

    private fun date(epochMillis: Long): String =
        Instant.ofEpochMilli(epochMillis).atZone(ZoneOffset.UTC).toLocalDate().toString()

    private fun instant(epochMillis: Long): String = Instant.ofEpochMilli(epochMillis).toString()

    private fun instantOrNull(epochMillis: Long): String? =
        if (epochMillis <= 0L) null else instant(epochMillis)

    private fun renderValue(value: Any?, indent: Int): String {
        val pad = "  ".repeat(indent)
        val inner = "  ".repeat(indent + 1)
        return when (value) {
            null -> "null"
            is String -> quote(value)
            is Boolean -> if (value) "true" else "false"
            is Int -> value.toString()
            is Long -> value.toString()
            is List<*> -> if (value.isEmpty()) {
                "[]"
            } else {
                value.joinToString(separator = ",\n", prefix = "[\n", postfix = "\n$pad]") { item ->
                    inner + renderValue(item, indent + 1)
                }
            }
            is Map<*, *> -> if (value.isEmpty()) {
                "{}"
            } else {
                value.entries.joinToString(separator = ",\n", prefix = "{\n", postfix = "\n$pad}") { entry ->
                    "$inner${quote(entry.key.toString())}: ${renderValue(entry.value, indent + 1)}"
                }
            }
            else -> error("El informe no exporta ${value.javaClass.name}")
        }
    }

    private fun quote(value: String): String = buildString {
        append('"')
        value.forEach { char ->
            when (char) {
                '\\' -> append("\\\\")
                '"' -> append("\\\"")
                '\n' -> append("\\n")
                '\r' -> append("\\r")
                '\t' -> append("\\t")
                else -> if (char.code < 0x20) append("\\u%04x".format(char.code)) else append(char)
            }
        }
        append('"')
    }
}
