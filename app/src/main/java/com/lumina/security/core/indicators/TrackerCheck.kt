package com.lumina.security.core.indicators

data class ObservedApp(
    val packageName: String,
    val classOrPackageNames: List<String>,
    val apkRead: Boolean,
)

data class TrackerHit(
    val packageName: String,
    val sdkName: String,
    val category: String,
    val source: String,
)

sealed class TrackerAssessment {
    data object NoneLoaded : TrackerAssessment()

    data class Checked(val hits: List<TrackerHit>) : TrackerAssessment()
}

object TrackerCheck {
    fun accepts(tracker: KnownTracker): Boolean =
        tracker.name.isNotBlank() &&
            tracker.category.isNotBlank() &&
            tracker.source.isNotBlank() &&
            tracker.listedOn.isNotBlank() &&
            isSpecific(tracker.signature)

    fun assess(observations: List<ObservedApp>, trackers: List<KnownTracker>): TrackerAssessment {
        val usable = trackers.filter { accepts(it) }
        if (usable.isEmpty()) return TrackerAssessment.NoneLoaded
        val hits = observations.flatMap { app ->
            visibleNames(app).flatMap { observed ->
                usable.filter { matches(observed, it.signature) }.map { tracker ->
                    TrackerHit(
                        packageName = app.packageName,
                        sdkName = tracker.name,
                        category = tracker.category,
                        source = tracker.source,
                    )
                }
            }
        }
        return TrackerAssessment.Checked(hits)
    }

    fun hitsFor(packageName: String, assessment: TrackerAssessment): List<TrackerHit> =
        when (assessment) {
            TrackerAssessment.NoneLoaded -> emptyList()
            is TrackerAssessment.Checked -> assessment.hits.filter { it.packageName == packageName }
        }

    /**
     * Busca firmas entre las clases que el APK define. Una clase coincide si su nombre
     * es la firma o empieza por ella más un punto, igual que con el nombre de paquete.
     * Sin lista cargada o sin clases, no hay coincidencias.
     */
    fun hitsInClasses(
        packageName: String,
        classNames: Iterable<String>,
        trackers: List<KnownTracker>,
    ): List<TrackerHit> {
        val bySignature = trackers.filter { accepts(it) }.groupBy { it.signature.trim().lowercase() }
        if (bySignature.isEmpty()) return emptyList()
        val found = LinkedHashMap<String, KnownTracker>()
        for (className in classNames) {
            var candidate = className.trim().lowercase()
            while (candidate.isNotEmpty()) {
                bySignature[candidate]?.forEach { found.putIfAbsent("${it.signature}|${it.name}", it) }
                val cut = candidate.lastIndexOf('.')
                if (cut <= 0) break
                candidate = candidate.substring(0, cut)
            }
        }
        return found.values.map {
            TrackerHit(packageName = packageName, sdkName = it.name, category = it.category, source = it.source)
        }
    }

    /**
     * El nombre de paquete siempre se ve. Los nombres de clase solo cuentan
     * si el APK se leyó. Esta versión no lo lee.
     */
    private fun visibleNames(app: ObservedApp): List<String> {
        val names = ArrayList<String>(1 + app.classOrPackageNames.size)
        names.add(app.packageName)
        if (app.apkRead) names.addAll(app.classOrPackageNames)
        return names
    }

    private fun matches(observed: String, signature: String): Boolean {
        val name = observed.trim()
        val needle = signature.trim()
        if (name.isEmpty() || !isSpecific(needle)) return false
        if (name.equals(needle, ignoreCase = true)) return true
        return name.startsWith("$needle.", ignoreCase = true)
    }

    /**
     * Paquete o clase de al menos tres segmentos.
     * Un fragmento, un dominio suelto o un prefijo de dos segmentos no entra.
     */
    private fun isSpecific(pattern: String): Boolean {
        if (pattern.length < 12) return false
        if (pattern.any { it == '*' || it == '?' || it == '/' || it == '\\' || it == '|' || it.isWhitespace() }) {
            return false
        }
        if (pattern.startsWith('.') || pattern.endsWith('.')) return false
        val parts = pattern.split('.')
        if (parts.size < 3) return false
        return parts.all { part ->
            part.length >= 2 && part[0].isLetter() && part.all { it.isLetterOrDigit() || it == '_' }
        }
    }
}
