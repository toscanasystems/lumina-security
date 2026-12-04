package com.lumina.security.feature.scan

import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.apps.AppListFilter
import com.lumina.security.core.apps.AppSight
import com.lumina.security.core.activity.AppUsage
import com.lumina.security.core.appscan.AppAnalysis
import com.lumina.security.core.history.ScanComparison
import com.lumina.security.core.indicators.TrackerHit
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
    AppReport,
    Activity,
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
    val appReport: AppAnalysis? = null,
    val appReportBusy: Boolean = false,
    val appReportNote: String? = null,
    val appReportExport: AppReportExport? = null,
    val sdkScan: SdkScanState = SdkScanState(),
    val activity: ActivityState = ActivityState(),
)

data class ForensicExport(
    val fileName: String,
    val body: String,
)

data class AppReportExport(
    val fileName: String,
    val mime: String,
    val body: String,
)

/** Actividad reciente que Android ya registra. Exige el acceso de uso. */
data class ActivityState(
    val loading: Boolean = false,
    val accessGranted: Boolean = false,
    val loaded: Boolean = false,
    val rows: List<AppUsage> = emptyList(),
    val note: String? = null,
)

/** Búsqueda de SDKs en las aplicaciones de usuario. No entra al historial ni a la puntuación. */
data class SdkScanState(
    val running: Boolean = false,
    val finished: Boolean = false,
    val done: Int = 0,
    val total: Int = 0,
    val apkRead: Int = 0,
    val hits: Map<String, List<TrackerHit>> = emptyMap(),
)
