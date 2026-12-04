package com.lumina.security.core.activity

import com.lumina.security.core.indicators.KnownStalkerware
import com.lumina.security.core.indicators.StalkerwareCheck
import com.lumina.security.core.indicators.StalkerwareEntry
import com.lumina.security.core.indicators.StalkerwareMatch

/**
 * Lo que el sistema registra de una aplicación en los últimos días.
 * Es observación: Lúmina no ejecuta la aplicación ni intercepta nada.
 */
data class AppUsage(
    val packageName: String,
    val label: String,
    /** Lúmina ve esta aplicación en su lista (icono de inicio). */
    val visible: Boolean,
    val systemApp: Boolean,
    val foregroundMillis: Long,
    val lastUsedEpochMillis: Long,
    val mobileBytes: Long?,
    val wifiBytes: Long?,
) {
    val totalBytes: Long?
        get() = if (mobileBytes == null && wifiBytes == null) null else (mobileBytes ?: 0L) + (wifiBytes ?: 0L)
}

object ActivityInsights {
    const val PERIOD_DAYS = 7
    const val BACKGROUND_DATA_THRESHOLD_BYTES = 10L * 1024 * 1024
    const val MAX_ROWS = 40

    const val LIMITS =
        "Es observación de las estadísticas que Android ya guarda: tiempo en primer plano y datos por aplicación en los últimos 7 días. " +
            "No ejecuta ni intercepta ninguna aplicación, no ve su tráfico ni a qué dominios se conecta. " +
            "Que una aplicación use datos sin estar a la vista es normal en sincronizaciones y música; no confirma nada."

    const val HIDDEN_NOTE =
        "Android registra actividad de paquetes que Lúmina no ve en su lista. Suelen ser servicios del sistema; " +
            "la actividad no dice más que eso."

    /** Datos sin tiempo en primer plano. Es un hecho para mirar, no una acusación. */
    fun dataWithoutForeground(app: AppUsage): Boolean =
        app.foregroundMillis == 0L && (app.totalBytes ?: 0L) >= BACKGROUND_DATA_THRESHOLD_BYTES

    fun stalkerware(
        app: AppUsage,
        entries: List<StalkerwareEntry> = KnownStalkerware.entries,
    ): List<StalkerwareMatch> = StalkerwareCheck.matchPackage(app.packageName, entries)

    /** Aplicaciones que no son del sistema, primero las que usaron datos sin estar a la vista. */
    fun userApps(all: List<AppUsage>): List<AppUsage> =
        all.filter { it.visible && !it.systemApp && (it.foregroundMillis > 0L || (it.totalBytes ?: 0L) > 0L) }
            .sortedWith(
                compareByDescending<AppUsage> { dataWithoutForeground(it) }
                    .thenByDescending { it.foregroundMillis }
                    .thenByDescending { it.totalBytes ?: 0L }
                    .thenBy { it.packageName },
            )
            .take(MAX_ROWS)

    /** Paquetes con actividad que Lúmina no ve. Se muestran aparte y sin etiqueta inventada. */
    fun unseen(all: List<AppUsage>): List<AppUsage> =
        all.filter { !it.visible && (it.foregroundMillis > 0L) }
            .sortedWith(compareByDescending<AppUsage> { it.foregroundMillis }.thenBy { it.packageName })
            .take(MAX_ROWS)

    fun stalkerwareHits(all: List<AppUsage>): List<Pair<AppUsage, List<StalkerwareMatch>>> =
        all.mapNotNull { app -> stalkerware(app).takeIf { it.isNotEmpty() }?.let { app to it } }

    fun duration(millis: Long): String {
        val minutes = millis / 60_000L
        return when {
            minutes < 1L -> "menos de 1 min"
            minutes < 60L -> "$minutes min"
            else -> {
                val hours = minutes / 60L
                val rest = minutes % 60L
                if (rest == 0L) "$hours h" else "$hours h $rest min"
            }
        }
    }

    fun bytes(value: Long): String {
        val kb = 1024.0
        val mb = kb * 1024
        val gb = mb * 1024
        return when {
            value >= gb -> "%.1f GB".format(java.util.Locale.US, value / gb)
            value >= mb -> "%.1f MB".format(java.util.Locale.US, value / mb)
            value >= kb -> "%.0f KB".format(java.util.Locale.US, value / kb)
            else -> "$value B"
        }
    }
}
