package com.lumina.security.core.indicators

data class ObservedApp(
    val packageName: String,
    val classOrPackageNames: List<String>,
    val apkRead: Boolean,
)

data class TrackerHit(
    val packageName: String,
    val sdkName: String,
    val source: String,
)

sealed class TrackerAssessment {
    data object NoneLoaded : TrackerAssessment()

    data object Unread : TrackerAssessment()

    data class Checked(val hits: List<TrackerHit>) : TrackerAssessment()
}

object TrackerCheck {
    fun assess(observations: List<ObservedApp>, trackers: List<KnownTracker>): TrackerAssessment {
        val usable = trackers.filter { it.name.isNotBlank() && it.source.isNotBlank() }
        if (usable.isEmpty()) return TrackerAssessment.NoneLoaded
        val readable = observations.filter { it.apkRead }
        if (readable.isEmpty()) return TrackerAssessment.Unread
        val hits = readable.flatMap { app ->
            usable.filter { tracker -> app.classOrPackageNames.any { matches(it, tracker.name) } }
                .map { tracker ->
                    TrackerHit(
                        packageName = app.packageName,
                        sdkName = tracker.name,
                        source = tracker.source,
                    )
                }
        }
        return TrackerAssessment.Checked(hits)
    }

    private fun matches(observed: String, trackerName: String): Boolean {
        val name = observed.trim()
        val needle = trackerName.trim()
        if (name.isEmpty() || needle.length < 4) return false
        return name.equals(needle, ignoreCase = true) || name.contains(needle, ignoreCase = true)
    }
}
