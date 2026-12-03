package com.lumina.security.feature.scan

import com.lumina.security.core.history.ScanComparison
import com.lumina.security.core.history.ScanRecord
import com.lumina.security.core.model.Finding
import com.lumina.security.core.security.RiskScore
import com.lumina.security.domain.HistoryStock

enum class LuminaDestination {
    Dashboard,
    Scan,
    Findings,
    Detail,
    Settings,
}

enum class ScanPhase {
    Idle,
    Running,
    Done,
    Failed,
}

enum class HistoryRecovery {
    None,
    Choose,
    Kept,
}

data class ScanUiState(
    val destination: LuminaDestination = LuminaDestination.Dashboard,
    val phase: ScanPhase = ScanPhase.Idle,
    val findings: List<Finding> = emptyList(),
    val score: RiskScore = RiskScore.EMPTY,
    val comparison: ScanComparison? = null,
    val historyNote: String? = null,
    val historyRecovery: HistoryRecovery = HistoryRecovery.None,
    val historyStock: HistoryStock = HistoryStock(analysisCount = 0, names = emptyList()),
    val historyRecords: List<ScanRecord> = emptyList(),
    val historyErasePrompt: Boolean = false,
    val historyEraseNote: String? = null,
    val selectedId: String? = null,
    val errorMessage: String? = null,
    val appVersion: String = "",
    val analyzedAtEpochMillis: Long? = null,
)
