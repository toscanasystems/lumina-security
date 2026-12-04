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
    fun assess(packageNames: List<String>, indicators: List<KnownIndicator>): IndicatorAssessment {
        val usable = indicators.filter { it.pattern.isNotBlank() && it.family.isNotBlank() && it.source.isNotBlank() }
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
        if (name.isEmpty() || needle.length < 4) return false
        return name.equals(needle, ignoreCase = true) || name.contains(needle, ignoreCase = true)
    }
}
