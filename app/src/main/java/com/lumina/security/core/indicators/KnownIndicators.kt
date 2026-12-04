package com.lumina.security.core.indicators

/**
 * Indicadores conocidos, copiados de los `package_names.txt` publicados
 * en el índice de MVT y en el repositorio de investigaciones de Amnesty.
 * No se descargan al ejecutar. Un patrón sin fuente no entra.
 * La procedencia de cada línea está en docs/INDICADORES.md.
 */
data class KnownIndicator(
    val pattern: String,
    val family: String,
    val source: String,
    val listedOn: String,
)

object KnownIndicators {
    private const val NOVI =
        "Amnesty International, Security Lab. https://github.com/AmnestyTech/investigations/blob/master/2024-12-16_serbia_novispy/package_names.txt"
    private const val RCS =
        "Google y Lookout, índice MVT. https://github.com/mvt-project/mvt-indicators/blob/main/2022-06-23_rcs_lab/package_names.txt"
    private const val WYRM =
        "Lookout, índice MVT. https://github.com/mvt-project/mvt-indicators/blob/main/2023-07-25_wyrmspy_dragonegg/package_names.txt"
    private const val SPYRTACUS =
        "Osservatorio Nessuno, índice MVT. https://github.com/mvt-project/mvt-indicators/blob/main/2026-04-09_sio_spyrtacus/package_names.txt"
    private const val MORPHEUS =
        "Osservatorio Nessuno, índice MVT. https://github.com/mvt-project/mvt-indicators/blob/main/2026-04-23_ips_morpheus/package_names.txt"
    private const val RESIDENT =
        "Reporteros sin Fronteras y RESIDENT.NGO, índice MVT. https://github.com/mvt-project/mvt-indicators/blob/main/ResidentBat/package_names.txt"
    private const val CELLEBRITE =
        "Citizen Lab, índice MVT. https://github.com/mvt-project/mvt-indicators/blob/main/cellebrite/package_names.txt"

    val entries: List<KnownIndicator> = listOf(
        KnownIndicator("com.serv.services", "NoviSpy", NOVI, "2024-12-16"),
        KnownIndicator("com.accesibilityservice", "NoviSpy", NOVI, "2024-12-16"),
        KnownIndicator("com.li.activity", "NoviSpy", NOVI, "2024-12-16"),
        KnownIndicator("com.gu.activity", "NoviSpy", NOVI, "2024-12-16"),
        KnownIndicator("com.androidservices.support", "RCS Lab", RCS, "2022-06-23"),
        KnownIndicator("com.vodaservices", "RCS Lab", RCS, "2022-06-23"),
        KnownIndicator("com.fintur.support", "RCS Lab", RCS, "2022-06-23"),
        KnownIndicator("com.xdja.safekeyservice", "RCS Lab", RCS, "2022-06-23"),
        KnownIndicator("com.xdja.jxclient", "RCS Lab", RCS, "2022-06-23"),
        KnownIndicator("com.android.system.configs.service", "WyrmSpy / DragonEgg", WYRM, "2023-07-25"),
        KnownIndicator("com.hx.rootwifi", "WyrmSpy / DragonEgg", WYRM, "2023-07-25"),
        KnownIndicator("com.adobe.flash.listen.beta", "WyrmSpy / DragonEgg", WYRM, "2023-07-25"),
        KnownIndicator("com.adobe.flash.jni", "WyrmSpy / DragonEgg", WYRM, "2023-07-25"),
        KnownIndicator("com.adobe.flash.dex", "WyrmSpy / DragonEgg", WYRM, "2023-07-25"),
        KnownIndicator("remote.google.rt.googleservice", "WyrmSpy / DragonEgg", WYRM, "2023-07-25"),
        KnownIndicator("com.elysium.core", "Spyrtacus", SPYRTACUS, "2026-04-09"),
        KnownIndicator("org.util.carriersvc", "Spyrtacus", SPYRTACUS, "2026-04-09"),
        KnownIndicator("sys.base.service", "Spyrtacus", SPYRTACUS, "2026-04-09"),
        KnownIndicator("com.android.core", "Morpheus", MORPHEUS, "2026-04-23"),
        KnownIndicator("com.android.cored", "Morpheus", MORPHEUS, "2026-04-23"),
        KnownIndicator("com.android.corew", "Morpheus", MORPHEUS, "2026-04-23"),
        KnownIndicator("com.google.android.service", "ResidentBat", RESIDENT, "2025-12-17"),
        KnownIndicator("com.google.bat", "ResidentBat", RESIDENT, "2025-12-17"),
        KnownIndicator("com.huaweisettingsapp.mkz", "ResidentBat", RESIDENT, "2025-12-17"),
        KnownIndicator("com.linkedln.service", "ResidentBat", RESIDENT, "2025-12-17"),
        KnownIndicator("com.oneplussync.bat", "ResidentBat", RESIDENT, "2025-12-17"),
        KnownIndicator("cm.google.android.apps.assistant", "ResidentBat", RESIDENT, "2025-12-17"),
        KnownIndicator("com.android.framework.safety", "ResidentBat", RESIDENT, "2025-12-17"),
        KnownIndicator("com.hihonor.core.service", "ResidentBat", RESIDENT, "2025-12-17"),
        KnownIndicator("com.client.appA", "Cellebrite", CELLEBRITE, "2026-01-22"),
    )

    const val EMPTY_NOTE = "No hay indicadores cargados en esta versión."

    const val NONE_NOTE = "No se encontró ninguna coincidencia contra la lista cargada."

    const val MATCH_NOTE =
        "Coincide con un indicador conocido. Esto no confirma una infección: requiere análisis externo."
}
