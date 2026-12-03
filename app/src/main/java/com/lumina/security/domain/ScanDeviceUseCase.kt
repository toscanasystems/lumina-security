package com.lumina.security.domain

import com.lumina.security.core.model.Finding
import com.lumina.security.core.rules.SecurityRules

class ScanDeviceUseCase(
    private val source: DeviceSnapshotSource,
) {
    fun execute(): List<Finding> {
        val snapshot = source.read()
        return SecurityRules.defaults.map { rule -> rule.evaluate(snapshot) }
    }
}
