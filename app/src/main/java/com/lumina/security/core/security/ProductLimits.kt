package com.lumina.security.core.security

import com.lumina.security.core.history.HistoryPolicy

object ProductLimits {
    const val DASHBOARD_NOTE =
        "La revisión ocurre en este dispositivo. Lúmina no envía datos, no muestra publicidad y no confirma si hay una infección."

    const val NOT_A_MALWARE_SCAN =
        "Lúmina no detecta malware ni spyware, no confirma infecciones y no identifica herramientas de vigilancia, incluido Pegasus."

    const val SCORE_NOTE =
        "La puntuación es el porcentaje del peor estado de estas doce comprobaciones. 100 significaría que todos los ajustes están así. No mide malware ni confirma una infección."

    const val VPN_ACTIVE_NETWORK_LIMIT =
        "La revisión de VPN solo mira la red activa. Una VPN que no sea esa red no aparece."

    const val HISTORY_NOTE =
        "Cada análisis se guarda cifrado en este dispositivo: fecha, versión de la app, puntuación visible, suma interna, máximo teórico y, por hallazgo, identificador, severidad, confianza, exposición, aporte y el valor leído. Ese valor no incluye nombres de paquete ni sujetos de certificados. Un registro anterior, sin ese valor, se sigue leyendo. No sale del dispositivo. " +
            "Se conservan los últimos " + HistoryPolicy.MAX_RECORDS + " análisis; al superar ese número se elimina el más antiguo. " +
            "Si el archivo no se puede leer, no se reescribe ni se borra: se puede dejar intacto o iniciar otro, y el anterior se renombra."

    const val FIRST_SCAN_HISTORY =
        "Este análisis quedó guardado en el dispositivo. El siguiente se compara solo si el máximo teórico es el mismo."

    const val HISTORY_UNREADABLE =
        "El historial no se puede leer. Puede deberse a un cambio de bloqueo, una restauración o una clave que ya no está. El archivo no se tocó y este análisis no se guardó. Puedes conservarlo así o iniciar un historial nuevo. El anterior se renombra y no se borra."

    const val HISTORY_KEPT =
        "El archivo ilegible se dejó intacto. Este análisis no se guardó."

    fun historyRestarted(archivedName: String): String =
        "El historial anterior se conservó como $archivedName y ya no se puede leer. Este análisis abre uno nuevo."
}
