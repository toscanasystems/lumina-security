package com.lumina.security.domain

import com.lumina.security.core.appscan.AppAnalysis
import com.lumina.security.core.indicators.TrackerHit

data class SdkProbe(
    val apkRead: Boolean,
    val hits: List<TrackerHit>,
)

/** Análisis estático local. Nada sale del teléfono. */
interface AppAnalysisSource {
    fun analyzeInstalled(packageName: String): AppAnalysis

    /** Analiza un APK que el usuario eligió con el selector de archivos del sistema. */
    fun analyzeFile(uri: String): AppAnalysis

    /** Solo busca SDKs entre las clases del APK instalado. */
    fun probeSdks(packageName: String): SdkProbe

    object Unavailable : AppAnalysisSource {
        override fun analyzeInstalled(packageName: String): AppAnalysis = error("Análisis no disponible")

        override fun analyzeFile(uri: String): AppAnalysis = error("Análisis no disponible")

        override fun probeSdks(packageName: String): SdkProbe = SdkProbe(apkRead = false, hits = emptyList())
    }
}
