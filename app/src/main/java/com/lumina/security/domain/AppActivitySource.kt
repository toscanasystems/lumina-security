package com.lumina.security.domain

import com.lumina.security.core.activity.AppUsage

/** Lee las estadísticas de uso que Android ya guarda. Exige el acceso de uso, que concede el usuario. */
interface AppActivitySource {
    fun accessGranted(): Boolean

    fun read(days: Int): List<AppUsage>

    object Unavailable : AppActivitySource {
        override fun accessGranted(): Boolean = false

        override fun read(days: Int): List<AppUsage> = emptyList()
    }
}
