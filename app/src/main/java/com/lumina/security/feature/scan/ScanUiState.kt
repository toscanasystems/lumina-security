package com.lumina.security.feature.scan

import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.apps.AppListFilter
import com.lumina.security.core.apps.AppSight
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
    Apps,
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
    val apps: List<AppSight> = emptyList(),
    val appsLoaded: Boolean = false,
    val appsNote: String? = null,
    val appFilter: AppListFilter = AppInventory.defaultFilter,
    val recentInstallsOnly: Boolean = false,
    val focusedPackage: String? = null,
    val appsReturn: LuminaDestination = LuminaDestination.Dashboard,
    val forensicExport: ForensicExport? = null,
    val forensicBusy: Boolean = false,
    val forensicNote: String? = null,
)

data class ForensicExport(
    val fileName: String,
    val body: String,
)
