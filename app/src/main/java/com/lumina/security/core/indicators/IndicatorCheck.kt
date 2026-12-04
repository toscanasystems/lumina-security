package com.lumina.security.core.indicators

data class IndicatorHit(
    val packageName: String,
    val family: String,
    val source: String,
)

sealed class IndicatorAssessment {
    data object NoneLoaded : IndicatorAssessment()

    data class Checked(val hits: List<IndicatorHit>) : IndicatorAssessment()
}

object IndicatorCheck {
    fun accepts(indicator: KnownIndicator): Boolean =
        indicator.pattern.isNotBlank() &&
            indicator.family.isNotBlank() &&
            indicator.source.isNotBlank() &&
            isSpecificPackage(indicator.pattern)

    fun assess(packageNames: List<String>, indicators: List<KnownIndicator>): IndicatorAssessment {
        val usable = indicators.filter { accepts(it) }
        if (usable.isEmpty()) return IndicatorAssessment.NoneLoaded
        val hits = packageNames.flatMap { packageName ->
            usable.filter { matches(packageName, it.pattern) }.map { indicator ->
                IndicatorHit(
                    packageName = packageName,
                    family = indicator.family,
                    source = indicator.source,
                )
            }
        }
        return IndicatorAssessment.Checked(hits)
    }

    fun hitsFor(packageName: String, assessment: IndicatorAssessment): List<IndicatorHit> =
        when (assessment) {
            IndicatorAssessment.NoneLoaded -> emptyList()
            is IndicatorAssessment.Checked -> assessment.hits.filter { it.packageName == packageName }
        }

    private fun matches(packageName: String, pattern: String): Boolean {
        val name = packageName.trim()
        val needle = pattern.trim()
        if (name.isEmpty() || !isSpecificPackage(needle)) return false
        if (name.equals(needle, ignoreCase = true)) return true
        val segments = needle.split('.')
        return segments.size >= 3 && name.startsWith("$needle.", ignoreCase = true)
    }

    /**
     * Paquete completo, o un prefijo de al menos tres segmentos.
     * Un comodín, un nombre de uno o dos caracteres, o un espacio no entra.
     */
    private fun isSpecificPackage(pattern: String): Boolean {
        if (pattern.length < 8) return false
        if (pattern.any { it == '*' || it == '?' || it.isWhitespace() }) return false
        val parts = pattern.split('.')
        if (parts.any { part -> part.isEmpty() || !part[0].isLetter() || part.any { !it.isLetterOrDigit() && it != '_' } }) {
            return false
        }
        if (parts.size >= 3) return parts.all { it.length >= 2 }
        if (parts.size == 2) return pattern.length >= 12 && parts.all { it.length >= 3 }
        return false
    }
}
