package com.lumina.security.core.security

/**
 * Umbrales locales de la v1. No son el calendario oficial de Google ni del fabricante.
 * [REVIEWED_ON] indica cuándo se eligieron, para que el resultado se pueda auditar.
 */
object SecurityPolicy {
    const val REVIEWED_ON = "2026-12-03"

    /** Android 15 (API 35): piso informativo de la heurística de versión. */
    const val CURRENT_SUPPORT_FLOOR_SDK = 35

    /** Android 13 (API 33): por debajo del piso, todavía no es el tramo más antiguo. */
    const val AGING_SDK = 33

    /** Android 10 (API 29): por debajo, la heurística marca el riesgo de versión como alto. */
    const val OUTDATED_SDK = 29

    const val PATCH_STALE_DAYS = 90L
    const val PATCH_CRITICAL_DAYS = 180L
}
