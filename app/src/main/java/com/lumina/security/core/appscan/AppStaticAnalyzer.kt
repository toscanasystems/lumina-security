package com.lumina.security.core.appscan

import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.indicators.StalkerwareMatch
import com.lumina.security.core.indicators.TrackerHit

/**
 * Reglas estáticas sobre los hechos del manifiesto.
 * Son heurísticas de Lúmina, no un estándar: cada hallazgo dice qué se leyó y qué hacer.
 * Los umbrales de targetSdk no son el calendario oficial de Google.
 */
object AppStaticAnalyzer {
    private const val ACCESSIBILITY = "android.permission.BIND_ACCESSIBILITY_SERVICE"
    private const val NOTIFICATIONS = "android.permission.BIND_NOTIFICATION_LISTENER_SERVICE"
    private const val DEVICE_ADMIN = "android.permission.BIND_DEVICE_ADMIN"
    private const val OVERLAY = "android.permission.SYSTEM_ALERT_WINDOW"
    private const val INSTALL = "android.permission.REQUEST_INSTALL_PACKAGES"
    private const val ALL_FILES = "android.permission.MANAGE_EXTERNAL_STORAGE"

    private const val MAX_NAMES = 6

    fun analyze(
        facts: AppFacts,
        trackerHits: List<TrackerHit>,
        stalkerware: List<StalkerwareMatch> = emptyList(),
    ): List<AppFinding> {
        val findings = ArrayList<AppFinding>()
        stalkerware.groupBy { it.family }.forEach { (family, matches) ->
            val via = matches.map { it.via.label }.distinct().joinToString(" y ")
            findings += AppFinding(
                id = "stalkerware:$family",
                severity = AppSeverity.HIGH,
                title = "Coincide con un indicador de stalkerware: $family",
                detail = "Coincide por $via con la lista pública de Echap. No confirma que sea stalkerware: " +
                    "la lista no garantiza exactitud y puede haber falsos positivos.",
                recommendation = "Si no instalaste esta aplicación tú, revisa quién tuvo acceso al teléfono. " +
                    "Quitarla puede avisar a quien la puso; si hay riesgo, busca apoyo antes.",
            )
        }
        if (facts.debuggable) {
            findings += AppFinding(
                id = "debuggable",
                severity = AppSeverity.HIGH,
                title = "La aplicación se puede depurar",
                detail = "El manifiesto la marca como depurable. Con ADB se puede adjuntar un depurador y leer su memoria y sus archivos.",
                recommendation = "Usa una compilación de producción, sin la marca de depuración.",
            )
        }
        val subject = facts.signerSubject.orEmpty()
        if (subject.contains("CN=Android Debug", ignoreCase = true)) {
            findings += AppFinding(
                id = "debug-signature",
                severity = AppSeverity.HIGH,
                title = "Firmada con el certificado de depuración",
                detail = "El certificado que la firma es el de depuración de Android Studio. Cualquiera puede firmar otra aplicación con el mismo certificado.",
                recommendation = "Publica y usa solo compilaciones firmadas con una clave de lanzamiento propia.",
            )
        }
        if (facts.cleartextTraffic) {
            findings += AppFinding(
                id = "cleartext",
                severity = AppSeverity.MEDIUM,
                title = "Permite tráfico sin cifrar",
                detail = "El manifiesto permite conexiones HTTP sin TLS. Lúmina no mira el tráfico: solo lee esa marca.",
                recommendation = "Usa HTTPS en todas las conexiones y desactiva el tráfico sin cifrar.",
            )
        }
        if (facts.targetSdk in 1..27) {
            findings += AppFinding(
                id = "old-target",
                severity = AppSeverity.MEDIUM,
                title = "Apunta a Android ${facts.targetSdk}, muy anterior",
                detail = "Su targetSdk es ${facts.targetSdk}. No recibe varias protecciones de las versiones recientes de Android. Umbral heurístico de Lúmina.",
                recommendation = "Pide una versión que apunte a una API reciente.",
            )
        } else if (facts.targetSdk in 28..32) {
            findings += AppFinding(
                id = "old-target",
                severity = AppSeverity.LOW,
                title = "Apunta a Android ${facts.targetSdk}, anterior",
                detail = "Su targetSdk es ${facts.targetSdk}. Hay protecciones más nuevas que esta versión no aplica. Umbral heurístico de Lúmina.",
                recommendation = "Busca una versión más reciente de la aplicación.",
            )
        }
        if (facts.allowBackup) {
            findings += AppFinding(
                id = "backup",
                severity = AppSeverity.LOW,
                title = "Permite copias de seguridad de sus datos",
                detail = "El manifiesto no desactiva las copias de seguridad. Sus datos pueden salir del teléfono en una copia.",
                recommendation = "Si guarda datos sensibles, conviene que la desactive.",
            )
        }
        if (facts.componentsRead) {
            exposed("service", "servicios", AppSeverity.MEDIUM, facts.services)?.let(findings::add)
            exposed("provider", "proveedores de contenido", AppSeverity.MEDIUM, facts.providers)?.let(findings::add)
            exposed("receiver", "receptores de difusión", AppSeverity.LOW, facts.receivers)?.let(findings::add)
            declared(facts.services, ACCESSIBILITY)?.let {
                findings += AppFinding(
                    id = "accessibility-service",
                    severity = AppSeverity.MEDIUM,
                    title = "Declara un servicio de accesibilidad",
                    detail = "Si el usuario lo activa, puede leer lo que aparece en pantalla y actuar sobre otras aplicaciones: $it",
                    recommendation = "Actívalo solo si la aplicación lo necesita de verdad.",
                )
            }
            declared(facts.services, NOTIFICATIONS)?.let {
                findings += AppFinding(
                    id = "notification-listener",
                    severity = AppSeverity.MEDIUM,
                    title = "Declara un lector de notificaciones",
                    detail = "Si el usuario lo concede, puede leer mensajes y códigos de verificación: $it",
                    recommendation = "Concédelo solo si la aplicación lo necesita de verdad.",
                )
            }
            declared(facts.receivers, DEVICE_ADMIN)?.let {
                findings += AppFinding(
                    id = "device-admin",
                    severity = AppSeverity.MEDIUM,
                    title = "Declara un administrador del dispositivo",
                    detail = "Si el usuario lo activa, puede bloquear o borrar el teléfono: $it",
                    recommendation = "Actívalo solo si sabes por qué la aplicación lo pide.",
                )
            }
        }
        val requested = facts.requestedPermissions
        if (OVERLAY in requested) {
            findings += AppFinding(
                id = "overlay",
                severity = AppSeverity.MEDIUM,
                title = "Pide dibujar sobre otras aplicaciones",
                detail = "Solicita SYSTEM_ALERT_WINDOW. Con ese acceso puede poner pantallas encima de otras.",
                recommendation = "Revisa en Ajustes si lo tiene concedido y quítalo si no lo necesitas.",
            )
        }
        if (ALL_FILES in requested) {
            findings += AppFinding(
                id = "all-files",
                severity = AppSeverity.MEDIUM,
                title = "Pide acceso a todos los archivos",
                detail = "Solicita MANAGE_EXTERNAL_STORAGE, que abre el almacenamiento compartido completo.",
                recommendation = "Concédelo solo a aplicaciones de archivos o copias de seguridad que conozcas.",
            )
        }
        if (INSTALL in requested) {
            findings += AppFinding(
                id = "install-packages",
                severity = AppSeverity.LOW,
                title = "Puede pedir instalar otras aplicaciones",
                detail = "Solicita REQUEST_INSTALL_PACKAGES. Es habitual en navegadores y gestores de archivos.",
                recommendation = "Quita el permiso si la aplicación no instala nada.",
            )
        }
        val groups = AppInventory.grantedRisk(requested).map { it.label() }.sorted()
        if (groups.isNotEmpty()) {
            findings += AppFinding(
                id = "sensitive-permissions",
                severity = AppSeverity.INFO,
                title = "Solicita permisos sensibles",
                detail = "El manifiesto pide: ${groups.joinToString(", ")}. Pedirlos no es lo mismo que tenerlos concedidos.",
                recommendation = "Revisa en Ajustes cuáles tiene concedidos y quita los que no use.",
            )
        }
        trackerHits.groupBy { it.sdkName }.forEach { (sdk, hits) ->
            val categories = hits.map { it.category }.distinct().joinToString("; ")
            findings += AppFinding(
                id = "tracker:$sdk",
                severity = AppSeverity.INFO,
                title = "Contiene el SDK $sdk",
                detail = "Categoría según Exodus Privacy: $categories. ${hits.first().source}. " +
                    "Que esté en la aplicación no confirma un uso indebido.",
                recommendation = "Decide si esa categoría te parece aceptable para esta aplicación.",
            )
        }
        return findings.sortedWith(compareByDescending<AppFinding> { it.severity.rank }.thenBy { it.id })
    }

    private fun exposed(
        key: String,
        plural: String,
        severity: AppSeverity,
        components: List<ComponentFact>,
    ): AppFinding? {
        val open = components.filter { it.exported && it.permission.isNullOrBlank() }
        if (open.isEmpty()) return null
        return AppFinding(
            id = "exported-$key",
            severity = severity,
            title = "${open.size} $plural exportados sin permiso",
            detail = "Otra aplicación del teléfono puede llamarlos sin pedir un permiso: ${names(open.map { it.name })}.",
            recommendation = "Revisa si deben ser públicos. Si no, deben ir sin exportar o protegidos por un permiso.",
        )
    }

    private fun declared(components: List<ComponentFact>, permission: String): String? {
        val hits = components.filter { it.permission == permission }
        if (hits.isEmpty()) return null
        return names(hits.map { it.name })
    }

    private fun names(all: List<String>): String {
        val shown = all.sorted().take(MAX_NAMES)
        val rest = all.size - shown.size
        return if (rest > 0) "${shown.joinToString(", ")} y $rest más" else shown.joinToString(", ")
    }
}
