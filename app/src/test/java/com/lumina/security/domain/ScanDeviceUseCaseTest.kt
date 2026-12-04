package com.lumina.security.domain

import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.DeviceSnapshot
import com.lumina.security.core.rules.testSnapshot
import com.lumina.security.core.security.ProductLimits
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class ScanDeviceUseCaseTest {
    @Test
    fun readsTheDeviceOnceAndReturnsNineFindings() {
        val source = CountingSource(testSnapshot())
        val findings = ScanDeviceUseCase(source).execute()

        assertEquals(1, source.reads)
        assertEquals(
            listOf(
                CheckId.NOTIFICATION_LISTENERS,
                CheckId.DEVICE_ADMINS,
                CheckId.ANDROID_VERSION,
                CheckId.SECURITY_PATCH,
                CheckId.SECURE_LOCK,
                CheckId.DEVELOPER_OPTIONS,
                CheckId.ADB_DEBUGGING,
                CheckId.VPN,
                CheckId.USER_CERTIFICATES,
                CheckId.VPN_WITH_USER_CERTIFICATE,
                CheckId.ACCESSIBILITY_SERVICES,
                CheckId.DEVELOPER_WIRELESS_DEBUG,
            ),
            findings.map { it.id },
        )
    }

    @Test
    fun everyFindingHasTheRequiredFieldsAndDoesNotClaimInfection() {
        val findings = ScanDeviceUseCase(CountingSource(testSnapshot(sdkInt = 23))).execute()
        assertEquals(12, findings.size)
        findings.forEach { finding ->
            assertTrue(finding.id.isNotBlank())
            assertTrue(finding.title.isNotBlank())
            assertTrue(finding.evidence.isNotBlank())
            assertTrue(finding.explanation.isNotBlank())
            assertTrue(finding.remediation.isNotBlank())
            assertTrue(finding.limitations.isNotBlank())
            assertFalse(finding.explanation.contains("Pegasus", ignoreCase = true))
            assertFalse(finding.explanation.contains("infectado", ignoreCase = true))
        }
    }

    @Test
    fun productCopyDeniesMalwareDetection() {
        assertTrue(ProductLimits.NOT_A_MALWARE_SCAN.startsWith("Lúmina no detecta"))
        assertFalse(ProductLimits.NOT_A_MALWARE_SCAN.contains("detecta Pegasus"))
        assertTrue(ProductLimits.DASHBOARD_NOTE.contains("no confirma"))
    }
}

private class CountingSource(
    private val snapshot: DeviceSnapshot,
) : DeviceSnapshotSource {
    var reads: Int = 0
        private set

    override fun read(): DeviceSnapshot {
        reads += 1
        return snapshot
    }
}
