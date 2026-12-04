package com.lumina.security.ui

import androidx.activity.compose.BackHandler
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.padding
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.lumina.security.feature.activity.ActivityScreen
import com.lumina.security.feature.appreport.AppReportScreen
import com.lumina.security.feature.apps.AppsScreen
import com.lumina.security.feature.dashboard.DashboardScreen
import com.lumina.security.feature.findings.FindingDetailScreen
import com.lumina.security.feature.findings.FindingsScreen
import com.lumina.security.feature.scan.LuminaDestination
import com.lumina.security.feature.scan.ScanScreen
import com.lumina.security.feature.scan.ScanViewModel
import com.lumina.security.feature.settings.SettingsScreen

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun LuminaHost(viewModel: ScanViewModel) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val apkPicker = rememberLauncherForActivityResult(ActivityResultContracts.OpenDocument()) { uri ->
        if (uri != null) viewModel.analyzeApkFile(uri.toString())
    }
    BackHandler(enabled = state.destination != LuminaDestination.Dashboard) {
        viewModel.onBack()
    }
    Scaffold(
        topBar = {
            if (state.destination != LuminaDestination.Dashboard) {
                TopAppBar(
                    title = { Text(titleFor(state.destination)) },
                    navigationIcon = {
                        IconButton(onClick = viewModel::onBack) {
                            Icon(
                                imageVector = Icons.AutoMirrored.Filled.ArrowBack,
                                contentDescription = "Atrás",
                            )
                        }
                    },
                )
            }
        },
    ) { padding ->
        Box(
            Modifier
                .padding(padding)
                .fillMaxSize(),
        ) {
            when (state.destination) {
                LuminaDestination.Dashboard -> DashboardScreen(
                    hasFindings = state.findings.isNotEmpty(),
                    onAnalyze = viewModel::analyze,
                    onOpenFindings = viewModel::openFindings,
                    onOpenApps = { viewModel.openApps() },
                    onOpenSettings = viewModel::openSettings,
                )
                LuminaDestination.Scan -> ScanScreen(
                    phase = state.phase,
                    errorMessage = state.errorMessage,
                    onRetry = viewModel::analyze,
                )
                LuminaDestination.Findings -> FindingsScreen(
                    findings = state.findings,
                    score = state.score,
                    comparison = state.comparison,
                    historyNote = state.historyNote,
                    historyRecovery = state.historyRecovery,
                    onKeepUnreadableHistory = viewModel::keepUnreadableHistory,
                    onStartNewHistory = viewModel::startNewHistory,
                    onOpenFinding = viewModel::openFinding,
                    onOpenApp = viewModel::openApps,
                    appVersion = state.appVersion,
                    analyzedAtEpochMillis = state.analyzedAtEpochMillis,
                )
                LuminaDestination.Detail -> FindingDetailScreen(
                    finding = state.findings.firstOrNull { it.id == state.selectedId },
                    score = state.score,
                    onOpenApp = viewModel::openApps,
                )
                LuminaDestination.Apps -> AppsScreen(
                    apps = state.apps,
                    loaded = state.appsLoaded,
                    note = state.appsNote,
                    filter = state.appFilter,
                    recentOnly = state.recentInstallsOnly,
                    focusedPackage = state.focusedPackage,
                    onFilter = viewModel::setAppFilter,
                    onRecent = viewModel::setRecentInstallsOnly,
                    sdkScan = state.sdkScan,
                    onAnalyze = viewModel::analyzeApp,
                    onPickApk = { apkPicker.launch(arrayOf("*/*")) },
                    onScanSdks = viewModel::scanSdks,
                    onOpenActivity = viewModel::openActivity,
                )
                LuminaDestination.Activity -> ActivityScreen(
                    state = state.activity,
                    onRefresh = viewModel::refreshActivity,
                )
                LuminaDestination.AppReport -> AppReportScreen(
                    analysis = state.appReport,
                    busy = state.appReportBusy,
                    note = state.appReportNote,
                    export = state.appReportExport,
                    onExport = viewModel::exportAppReport,
                    onExportConsumed = viewModel::consumeAppReportExport,
                )
                LuminaDestination.Settings -> SettingsScreen(
                    historyStock = state.historyStock,
                    historyRecords = state.historyRecords,
                    historyErasePrompt = state.historyErasePrompt,
                    historyEraseNote = state.historyEraseNote,
                    onRequestHistoryErase = viewModel::requestHistoryErase,
                    onConfirmHistoryErase = viewModel::confirmHistoryErase,
                    onDismissHistoryErase = viewModel::dismissHistoryErase,
                    forensicExport = state.forensicExport,
                    forensicBusy = state.forensicBusy,
                    forensicNote = state.forensicNote,
                    onExportForensic = viewModel::exportForensic,
                    onExportConsumed = viewModel::consumeForensicExport,
                )
            }
        }
    }
}

private fun titleFor(destination: LuminaDestination): String = when (destination) {
    LuminaDestination.Dashboard -> "Lúmina"
    LuminaDestination.Scan -> "Análisis"
    LuminaDestination.Findings -> "Hallazgos"
    LuminaDestination.Detail -> "Hallazgo"
    LuminaDestination.Settings -> "Acerca de"
    LuminaDestination.Apps -> "Aplicaciones"
    LuminaDestination.AppReport -> "Informe de la aplicación"
    LuminaDestination.Activity -> "Actividad reciente"
}
