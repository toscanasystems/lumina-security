package com.lumina.security.core.appscan

import com.lumina.security.core.indicators.StalkerwareMatch
import com.lumina.security.core.indicators.TrackerHit

/**
 * Análisis estático de una aplicación, hecho en el teléfono.
 * No puntúa, no entra al historial cifrado y no cambia el máximo teórico.
 */
enum class AppOrigin(val label: String) {
    INSTALLED("Instalada en este teléfono"),
    FILE("Archivo APK elegido"),
}

enum class AppSeverity(val label: String, val rank: Int) {
    HIGH("Alto", 3),
    MEDIUM("Medio", 2),
    LOW("Bajo", 1),
    INFO("Informativo", 0),
}

data class ComponentFact(
    val name: String,
    val exported: Boolean,
    /** Permiso que protege al componente. En un proveedor, el de lectura o el de escritura. */
    val permission: String?,
)

data class AppFacts(
    val packageName: String,
    val label: String,
    val versionName: String,
    val versionCode: Long,
    val targetSdk: Int,
    val minSdk: Int,
    val systemApp: Boolean,
    val debuggable: Boolean,
    val allowBackup: Boolean,
    val cleartextTraffic: Boolean,
    val requestedPermissions: List<String>,
    val componentsRead: Boolean,
    val services: List<ComponentFact>,
    val receivers: List<ComponentFact>,
    val providers: List<ComponentFact>,
    val signerSubject: String?,
    val signerSha256: String?,
    val signerSha1: String? = null,
)

data class AppFinding(
    val id: String,
    val severity: AppSeverity,
    val title: String,
    val detail: String,
    val recommendation: String,
)

data class AppAnalysis(
    val origin: AppOrigin,
    val facts: AppFacts,
    val findings: List<AppFinding>,
    val trackerHits: List<TrackerHit>,
    val apkRead: Boolean,
    val apkNote: String?,
    val classesRead: Int,
    val dexFiles: Int,
    val stalkerware: List<StalkerwareMatch> = emptyList(),
) {
    fun count(severity: AppSeverity): Int = findings.count { it.severity == severity }

    /** Un SDK por nombre, aunque Exodus liste varias firmas para él. */
    fun trackerNames(): List<String> = trackerHits.map { it.sdkName }.distinct()

    companion object {
        const val LIMITS =
            "Son comprobaciones locales de Lúmina sobre el manifiesto y los nombres de clase. " +
                "No ejecutan la aplicación, no miran su tráfico y no confirman una vulnerabilidad ni un uso indebido. " +
                "Que no haya coincidencias no significa que la aplicación sea segura. " +
                "Orientación informativa; no sustituye una revisión profesional."
    }
}
