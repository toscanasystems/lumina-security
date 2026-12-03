package com.lumina.security.core.history

import com.lumina.security.core.model.Confidence
import com.lumina.security.core.model.Exposure
import com.lumina.security.core.model.Severity
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanComparerTest {
    @Test
    fun sameMaximumComparesVisibleScores() {
        val comparison = ScanComparer.compare(
            record(maximum = 452, score = 34, findings = listOf(stored("android.version", Severity.MEDIUM))),
            record(maximum = 452, score = 19, findings = listOf(stored("android.version", Severity.MEDIUM)), at = 1),
        )
        assertTrue(comparison.comparable)
        assertEquals(-15, comparison.scoreDelta)
        assertTrue(comparison.summary().contains("Mismo máximo teórico (452)"))
        assertTrue(comparison.summary().contains("bajó 15"))
        assertFalse(comparison.summary().contains("versiones de la app son distintas"))
    }

    @Test
    fun differentAppVersionsWarnWithoutBlockingTheComparison() {
        val comparison = ScanComparer.compare(
            record(
                maximum = 452,
                score = 34,
                findings = listOf(stored("android.version", Severity.MEDIUM)),
                version = "0.2.0",
            ),
            record(
                maximum = 452,
                score = 19,
                findings = listOf(stored("android.version", Severity.MEDIUM)),
                version = "0.3.0",
            ),
        )
        assertTrue(comparison.comparable)
        assertEquals(-15, comparison.scoreDelta)
        assertTrue(comparison.summary().contains("0.2.0"))
        assertTrue(comparison.summary().contains("0.3.0"))
        assertTrue(comparison.summary().contains("no impide la comparación"))
        assertFalse(comparison.summary().contains("no se comparan"))
    }

    @Test
    fun differentMaximumDoesNotCompareScores() {
        val comparison = ScanComparer.compare(
            record(
                maximum = 452,
                score = 34,
                findings = listOf(
                    stored("device.secure_lock", Severity.HIGH),
                    stored("device.adb_debugging", Severity.MEDIUM),
                ),
            ),
            record(
                maximum = 500,
                score = 10,
                findings = listOf(
                    stored("device.secure_lock", Severity.LOW),
                    stored("network.vpn", Severity.INFO),
                ),
            ),
        )
        assertFalse(comparison.comparable)
        assertNull(comparison.scoreDelta)
        assertTrue(comparison.summary().contains("no se comparan"))
        assertTrue(comparison.appeared.isEmpty())
        assertTrue(comparison.resolved.isEmpty())
        assertEquals("device.secure_lock", comparison.severityChanged.single().id)
        assertEquals(Severity.HIGH, comparison.severityChanged.single().before)
        assertEquals(Severity.LOW, comparison.severityChanged.single().after)
    }

    @Test
    fun newAndResolvedFindingsAreDetected() {
        val comparison = ScanComparer.compare(
            record(
                maximum = 452,
                score = 40,
                findings = listOf(
                    stored("device.secure_lock", Severity.HIGH),
                    stored("device.adb_debugging", Severity.MEDIUM),
                ),
            ),
            record(
                maximum = 452,
                score = 20,
                findings = listOf(
                    stored("device.adb_debugging", Severity.MEDIUM),
                    stored("network.vpn", Severity.INFO),
                ),
            ),
        )
        assertTrue(comparison.comparable)
        assertEquals(listOf("network.vpn"), comparison.appeared.map { it.id })
        assertEquals(listOf("device.secure_lock"), comparison.resolved.map { it.id })
        assertTrue(comparison.severityChanged.isEmpty())
    }
}

private fun record(
    maximum: Int,
    score: Int,
    findings: List<StoredFinding>,
    at: Long = 0,
    version: String = "0.2.0",
) = ScanRecord(
    recordedAtEpochMillis = at,
    appVersion = version,
    visibleScore = score,
    internalSum = score,
    theoreticalMaximum = maximum,
    findings = findings,
)

private fun stored(id: String, severity: Severity) = StoredFinding(
    id = id,
    severity = severity,
    confidence = Confidence.HIGH,
    exposure = Exposure.MEDIUM,
    points = 44,
)
