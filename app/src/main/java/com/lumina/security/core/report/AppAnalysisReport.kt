package com.lumina.security.core.report

import com.lumina.security.core.appscan.AppAnalysis
import com.lumina.security.core.appscan.AppSeverity
import java.time.Instant
import java.time.ZoneOffset

enum class AppReportFormat(val extension: String, val mime: String) {
    HTML("html", "text/html"),
    JSON("json", "application/json"),
}

/**
 * Informe de una sola aplicación, en HTML o JSON.
 * El HTML es un solo archivo: sin scripts, sin imágenes y sin recursos externos.
 * No incluye rutas del teléfono. Lo que se escribe viene del manifiesto y se escapa.
 */
object AppAnalysisReport {
    const val FILE_PREFIX = "lumina-app-"

    data class Input(
        val appVersion: String,
        val generatedAtEpochMillis: Long,
        val analysis: AppAnalysis,
    )

    fun fileName(input: Input, format: AppReportFormat): String {
        val safe = input.analysis.facts.packageName.replace(Regex("[^A-Za-z0-9._-]"), "_").take(80)
        return "$FILE_PREFIX$safe-${date(input.generatedAtEpochMillis)}.${format.extension}"
    }

    fun render(input: Input, format: AppReportFormat): String = when (format) {
        AppReportFormat.HTML -> html(input)
        AppReportFormat.JSON -> json(input)
    }

    private fun date(epochMillis: Long): String =
        Instant.ofEpochMilli(epochMillis).atZone(ZoneOffset.UTC).toLocalDate().toString()

    // ---------- HTML ----------

    fun escape(value: String): String = buildString(value.length + 16) {
        value.forEach { char ->
            when (char) {
                '&' -> append("&amp;")
                '<' -> append("&lt;")
                '>' -> append("&gt;")
                '"' -> append("&quot;")
                '\'' -> append("&#39;")
                else -> append(char)
            }
        }
    }

    private fun badgeStyle(severity: AppSeverity): String = when (severity) {
        AppSeverity.HIGH -> "background:#8C1D18;color:#fff"
        AppSeverity.MEDIUM -> "background:#FDE9B8;color:#5C3B00"
        AppSeverity.LOW -> "background:#E0ECEC;color:#0F4545"
        AppSeverity.INFO -> "background:#E5E7EB;color:#111827"
    }

    private fun html(input: Input): String {
        val analysis = input.analysis
        val facts = analysis.facts
        val e = ::escape
        return buildString {
            append("<!doctype html>\n<html lang=\"es\">\n<head>\n<meta charset=\"utf-8\">\n")
            append("<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\n")
            append("<title>Lúmina — ${e(facts.label)}</title>\n<style>\n")
            append(
                "body{font-family:system-ui,sans-serif;margin:0;background:#F6F8F8;color:#10201F;line-height:1.5}" +
                    "main{max-width:760px;margin:0 auto;padding:24px 16px}" +
                    "h1{font-size:1.5rem;margin:0}h2{font-size:1.1rem;margin:28px 0 8px;color:#1A6B6B}" +
                    ".sub{color:#4B5B5A;font-size:.9rem}" +
                    ".card{background:#fff;border:1px solid #D5E0DF;border-radius:10px;padding:12px 14px;margin:10px 0}" +
                    ".badge{display:inline-block;border-radius:6px;padding:1px 8px;font-size:.8rem;font-weight:600;margin-right:6px}" +
                    "table{border-collapse:collapse;width:100%}td{padding:4px 8px;border-bottom:1px solid #E3EAEA;" +
                    "vertical-align:top;font-size:.92rem}td:first-child{color:#4B5B5A;width:40%}" +
                    ".rec{color:#0F4545;font-size:.92rem}footer{margin-top:32px;color:#4B5B5A;font-size:.85rem}\n",
            )
            append("</style>\n</head>\n<body>\n<main>\n")
            append("<h1>${e(facts.label)}</h1>\n")
            append("<p class=\"sub\">${e(facts.packageName)} · versión ${e(facts.versionName.ifBlank { "sin dato" })} · ${e(analysis.origin.label)}</p>\n")
            append("<h2>Resumen</h2>\n<p>")
            append(
                AppSeverity.entries.joinToString(" · ") { "${e(it.label)} ${analysis.count(it)}" },
            )
            append("</p>\n<h2>Hallazgos</h2>\n")
            if (analysis.findings.isEmpty()) {
                append("<div class=\"card\">No se encontró ninguna coincidencia contra las reglas cargadas. ")
                append("Eso no significa que la aplicación sea segura.</div>\n")
            }
            analysis.findings.forEach { finding ->
                append("<div class=\"card\"><span class=\"badge\" style=\"${badgeStyle(finding.severity)}\">")
                append("${e(finding.severity.label)}</span><strong>${e(finding.title)}</strong>\n")
                append("<div>${e(finding.detail)}</div>\n")
                append("<div class=\"rec\">Qué hacer: ${e(finding.recommendation)}</div></div>\n")
            }
            append("<h2>Datos del manifiesto</h2>\n<div class=\"card\"><table>\n")
            row("Paquete", facts.packageName)
            row("Versión", "${facts.versionName.ifBlank { "sin dato" }} (${facts.versionCode})")
            row("targetSdk / minSdk", "${facts.targetSdk} / ${if (facts.minSdk > 0) facts.minSdk.toString() else "sin dato"}")
            row("Depurable", yesNo(facts.debuggable))
            row("Copias de seguridad", yesNo(facts.allowBackup))
            row("Tráfico sin cifrar", yesNo(facts.cleartextTraffic))
            row("Firmante", facts.signerSubject ?: "sin dato")
            row("SHA-256 del certificado", facts.signerSha256 ?: "sin dato")
            row("SHA-1 del certificado", facts.signerSha1 ?: "sin dato")
            row("Permisos pedidos", facts.requestedPermissions.size.toString())
            if (facts.componentsRead) {
                row("Servicios / receptores / proveedores", "${facts.services.size} / ${facts.receivers.size} / ${facts.providers.size}")
            } else {
                row("Componentes", "no se pudieron leer")
            }
            append("</table></div>\n")
            if (facts.requestedPermissions.isNotEmpty()) {
                append("<h2>Permisos pedidos</h2>\n<div class=\"card\">")
                append(facts.requestedPermissions.sorted().joinToString("<br>") { e(it) })
                append("</div>\n")
            }
            append("<h2>Clases del APK</h2>\n<div class=\"card\">")
            if (analysis.apkRead) {
                append("Se leyeron ${analysis.classesRead} clases de ${analysis.dexFiles} archivos DEX. ")
                val names = analysis.trackerNames()
                append(if (names.isEmpty()) "No se encontró ninguna coincidencia contra la lista de SDKs cargada." else "SDKs de la lista: ${e(names.joinToString(", "))}.")
            } else {
                append(e(analysis.apkNote ?: "No se leyó el APK."))
            }
            append("</div>\n<footer>Generado por Lúmina ${e(input.appVersion)} el ${e(Instant.ofEpochMilli(input.generatedAtEpochMillis).toString())}. ")
            append("${e(AppAnalysis.LIMITS)}</footer>\n</main>\n</body>\n</html>\n")
        }
    }

    private fun StringBuilder.row(name: String, value: String) {
        append("<tr><td>${escape(name)}</td><td>${escape(value)}</td></tr>\n")
    }

    private fun yesNo(value: Boolean) = if (value) "Sí" else "No"

    // ---------- JSON ----------

    private fun json(input: Input): String {
        val analysis = input.analysis
        val facts = analysis.facts
        val root = linkedMapOf<String, Any?>(
            "limits" to AppAnalysis.LIMITS,
            "lumina_version" to input.appVersion,
            "generated_at" to Instant.ofEpochMilli(input.generatedAtEpochMillis).toString(),
            "origin" to analysis.origin.name.lowercase(),
            "app" to linkedMapOf(
                "package_name" to facts.packageName,
                "label" to facts.label,
                "version_name" to facts.versionName,
                "version_code" to facts.versionCode,
                "target_sdk" to facts.targetSdk,
                "min_sdk" to facts.minSdk,
                "debuggable" to facts.debuggable,
                "allow_backup" to facts.allowBackup,
                "cleartext_traffic" to facts.cleartextTraffic,
                "signer_subject" to facts.signerSubject,
                "signer_sha256" to facts.signerSha256,
                "signer_sha1" to facts.signerSha1,
            ),
            "stalkerware_matches" to analysis.stalkerware.map {
                linkedMapOf("family" to it.family, "via" to it.via.name.lowercase(), "source" to it.source)
            },
            "summary" to linkedMapOf<String, Any?>().also { map ->
                AppSeverity.entries.forEach { map[it.name.lowercase()] = analysis.count(it) }
            },
            "findings" to analysis.findings.map {
                linkedMapOf(
                    "id" to it.id,
                    "severity" to it.severity.name.lowercase(),
                    "title" to it.title,
                    "detail" to it.detail,
                    "recommendation" to it.recommendation,
                )
            },
            "permissions_requested" to facts.requestedPermissions.sorted(),
            "components" to linkedMapOf(
                "read" to facts.componentsRead,
                "exported_without_permission" to linkedMapOf(
                    "services" to facts.services.filter { it.exported && it.permission.isNullOrBlank() }.map { it.name }.sorted(),
                    "receivers" to facts.receivers.filter { it.exported && it.permission.isNullOrBlank() }.map { it.name }.sorted(),
                    "providers" to facts.providers.filter { it.exported && it.permission.isNullOrBlank() }.map { it.name }.sorted(),
                ),
            ),
            "apk" to linkedMapOf(
                "read" to analysis.apkRead,
                "note" to analysis.apkNote,
                "dex_files" to analysis.dexFiles,
                "classes_read" to analysis.classesRead,
            ),
            "sdks" to analysis.trackerHits.map {
                linkedMapOf(
                    "name" to it.sdkName,
                    "category" to it.category,
                    "source" to it.source,
                )
            }.distinct(),
        )
        return renderValue(root, 0) + "\n"
    }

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
