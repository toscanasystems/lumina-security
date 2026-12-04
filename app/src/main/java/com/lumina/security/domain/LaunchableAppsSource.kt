package com.lumina.security.domain

import com.lumina.security.core.apps.AppSight

/**
 * Aplicaciones con actividad de inicio que el sistema deja ver sin un permiso extra.
 * No es la lista completa del teléfono.
 */
fun interface LaunchableAppsSource {
    fun read(): List<AppSight>
}
