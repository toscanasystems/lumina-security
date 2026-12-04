package com.lumina.security.feature.scan

import android.util.Log
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.lumina.security.core.history.ScanComparer
import com.lumina.security.core.history.ScanRecord
import com.lumina.security.core.security.ProductLimits
import com.lumina.security.core.security.RiskScoreCalculator
import com.lumina.security.domain.HistoryAccessException
import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.apps.AppListFilter
import com.lumina.security.core.appscan.AppAnalysis
import com.lumina.security.core.indicators.TrackerHit
import com.lumina.security.core.report.AppAnalysisReport
import com.lumina.security.core.report.AppReportFormat
import com.lumina.security.core.report.ForensicReport
import com.lumina.security.core.activity.ActivityInsights
import com.lumina.security.domain.AppActivitySource
import com.lumina.security.domain.AppAnalysisSource
import com.lumina.security.domain.DeviceSnapshotSource
import com.lumina.security.domain.LaunchableAppsSource
import com.lumina.security.domain.ScanDeviceUseCase
import com.lumina.security.domain.summary
import com.lumina.security.domain.ScanHistoryStore
import com.lumina.security.domain.devCauseChain
import com.lumina.security.domain.historySaveNote
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.util.concurrent.atomic.AtomicBoolean

class ScanViewModel(
    private val scanDevice: ScanDeviceUseCase,
    private val history: ScanHistoryStore,
    private val appVersion: String,
    private val launchableApps: LaunchableAppsSource = LaunchableAppsSource { emptyList() },
    private val deviceSnapshot: DeviceSnapshotSource = DeviceSnapshotSource {
        throw IllegalStateException("sin lectura")
    },
    private val clock: () -> Long = { System.currentTimeMillis() },
    private val appAnalysis: AppAnalysisSource = AppAnalysisSource.Unavailable,
    private val appActivity: AppActivitySource = AppActivitySource.Unavailable,
) : ViewModel() {
    private val _uiState = MutableStateFlow(ScanUiState(appVersion = appVersion))
    val uiState: StateFlow<ScanUiState> = _uiState.asStateFlow()
    private val startingNewHistory = AtomicBoolean(false)

    fun analyze() {
        if (_uiState.value.phase == ScanPhase.Running) return
        _uiState.value = _uiState.value.copy(
            destination = LuminaDestination.Scan,
            phase = ScanPhase.Running,
            errorMessage = null,
            selectedId = null,
        )
        viewModelScope.launch {
            val outcome = runCatching {
                withContext(Dispatchers.Default) { scanDevice.execute() }
            }
            val recorded = outcome.getOrNull()?.let { findings ->
                val score = RiskScoreCalculator.calculate(findings)
                score to recordHistory(findings, score)
            }
            _uiState.update { state ->
                outcome.fold(
                    onSuccess = { findings ->
                        val (score, historyResult) = recorded ?: return@fold state
                        val stillOnScan = state.destination == LuminaDestination.Scan
                        state.copy(
                            phase = ScanPhase.Done,
                            findings = findings,
                            score = score,
                            analyzedAtEpochMillis = historyResult.recordedAtEpochMillis,
                            comparison = historyResult.comparison,
                            historyNote = historyResult.note,
                            historyRecovery = historyResult.recovery,
                            errorMessage = null,
                            destination = if (stillOnScan) LuminaDestination.Findings else state.destination,
                        )
                    },
                    onFailure = {
                        state.copy(
                            phase = ScanPhase.Failed,
                            errorMessage = "No se pudo leer la configuración local del dispositivo.",
                        )
                    },
                )
            }
        }
    }

    private suspend fun recordHistory(
        findings: List<com.lumina.security.core.model.Finding>,
        score: com.lumina.security.core.security.RiskScore,
    ): RecordedHistory = withContext(Dispatchers.IO) {
        val recordedAt = clock()
        val record = ScanRecord.from(findings, score, recordedAt, appVersion)
        val previous = try {
            history.loadAll().maxByOrNull { it.recordedAtEpochMillis }
        } catch (error: HistoryAccessException) {
            logHistory(error)
            return@withContext RecordedHistory(
                recordedAtEpochMillis = recordedAt,
                comparison = null,
                note = "${historySaveNote(error.failure)} ${ProductLimits.HISTORY_UNREADABLE}",
                recovery = HistoryRecovery.Choose,
            )
        } catch (_: Exception) {
            return@withContext RecordedHistory(
                recordedAtEpochMillis = recordedAt,
                comparison = null,
                note = "No se pudo leer el historial local. Este análisis no se guardó, para no borrar el anterior.",
                recovery = HistoryRecovery.Choose,
            )
        }
        val comparison = previous?.let { ScanComparer.compare(it, record) }
        try {
            history.save(record)
        } catch (error: HistoryAccessException) {
            logHistory(error)
            return@withContext RecordedHistory(
                recordedAtEpochMillis = recordedAt,
                comparison = comparison,
                note = historySaveNote(error.failure),
            )
        } catch (error: Exception) {
            Log.w("LuminaHistory", "WRITE ${error.devCauseChain()}")
            return@withContext RecordedHistory(
                recordedAtEpochMillis = recordedAt,
                comparison = comparison,
                note = historySaveNote(com.lumina.security.domain.HistoryFailure.WRITE),
            )
        }
        refreshHistoryStock()
        RecordedHistory(
            recordedAtEpochMillis = recordedAt,
            comparison = comparison,
            note = if (previous == null) ProductLimits.FIRST_SCAN_HISTORY else null,
            recovery = HistoryRecovery.None,
        )
    }

    fun keepUnreadableHistory() {
        _uiState.update { state ->
            if (state.historyRecovery != HistoryRecovery.Choose) state
            else state.copy(
                historyRecovery = HistoryRecovery.Kept,
                historyNote = ProductLimits.HISTORY_KEPT,
            )
        }
    }

    fun startNewHistory() {
        val snapshot = _uiState.value
        if (snapshot.historyRecovery == HistoryRecovery.None || snapshot.findings.isEmpty()) return
        if (!startingNewHistory.compareAndSet(false, true)) return
        viewModelScope.launch {
            val archived = withContext(Dispatchers.IO) {
                runCatching { history.archiveUnreadable(clock()) }
            }
            val archivedName = archived.getOrNull()
            if (archivedName == null) {
                startingNewHistory.set(false)
                _uiState.update {
                    it.copy(historyNote = "No se pudo apartar el historial ilegible. El archivo no se borró.")
                }
                return@launch
            }
            val saved = withContext(Dispatchers.IO) {
                runCatching {
                    history.save(
                        ScanRecord.from(snapshot.findings, snapshot.score, clock(), appVersion),
                    )
                }
            }
            startingNewHistory.set(false)
            _uiState.update { state ->
                if (saved.isSuccess) {
                    state.copy(
                        comparison = null,
                        historyRecovery = HistoryRecovery.None,
                        historyNote = ProductLimits.historyRestarted(archivedName),
                    )
                } else {
                    state.copy(
                        historyRecovery = HistoryRecovery.None,
                        historyNote = "El historial anterior se conservó como $archivedName y ya no se puede leer. Este análisis no se pudo guardar en el nuevo.",
                    )
                }
            }
        }
    }

    fun openSettings() {
        _uiState.update { it.copy(destination = LuminaDestination.Settings, historyErasePrompt = false) }
        refreshHistoryStock()
    }

    fun requestHistoryErase() {
        if (!_uiState.value.historyStock.offersErase) return
        _uiState.update { it.copy(historyErasePrompt = true) }
    }

    fun dismissHistoryErase() {
        _uiState.update { it.copy(historyErasePrompt = false) }
    }

    fun confirmHistoryErase() {
        if (!_uiState.value.historyErasePrompt) return
        _uiState.update { it.copy(historyErasePrompt = false) }
        viewModelScope.launch {
            val result = withContext(Dispatchers.IO) { history.eraseHistory() }
            val stock = withContext(Dispatchers.IO) { history.historyStock() }
            val records = withContext(Dispatchers.IO) {
                runCatching { history.loadAll().sortedByDescending { it.recordedAtEpochMillis } }
                    .getOrDefault(emptyList())
            }
            _uiState.update { state ->
                state.copy(
                    historyStock = stock,
                    historyRecords = records,
                    historyEraseNote = result.summary(),
                    comparison = if (result.activeDeleted) null else state.comparison,
                    historyRecovery = if (result.activeDeleted) HistoryRecovery.None else state.historyRecovery,
                    historyNote = if (result.activeDeleted) null else state.historyNote,
                )
            }
        }
    }

    private fun refreshHistoryStock() {
        viewModelScope.launch {
            val stock = withContext(Dispatchers.IO) { history.historyStock() }
            val records = withContext(Dispatchers.IO) {
                runCatching { history.loadAll().sortedByDescending { it.recordedAtEpochMillis } }
                    .getOrDefault(emptyList())
            }
            _uiState.update { it.copy(historyStock = stock, historyRecords = records) }
        }
    }

    fun openApps(packageName: String? = null) {
        _uiState.update { state ->
            val back = if (state.destination == LuminaDestination.Apps) state.appsReturn else state.destination
            state.copy(
                destination = LuminaDestination.Apps,
                focusedPackage = packageName,
                appsReturn = back,
                appsLoaded = false,
                appsNote = null,
            )
        }
        viewModelScope.launch {
            val read = runCatching { withContext(Dispatchers.IO) { launchableApps.read() } }
            _uiState.update { state ->
                if (state.destination != LuminaDestination.Apps) return@update state
                read.fold(
                    onSuccess = { apps ->
                        state.copy(
                            apps = AppInventory.ordered(apps),
                            appsLoaded = true,
                            appsNote = null,
                        )
                    },
                    onFailure = {
                        state.copy(
                            apps = emptyList(),
                            appsLoaded = true,
                            appsNote = "No se pudo leer la lista. No se afirma que no haya aplicaciones.",
                        )
                    },
                )
            }
        }
    }

    fun setAppFilter(filter: AppListFilter) {
        _uiState.update { it.copy(appFilter = filter) }
    }

    fun setRecentInstallsOnly(enabled: Boolean) {
        _uiState.update { it.copy(recentInstallsOnly = enabled) }
    }

    fun exportForensic() {
        if (_uiState.value.forensicBusy) return
        _uiState.update { it.copy(forensicBusy = true, forensicNote = null, forensicExport = null) }
        viewModelScope.launch {
            val read = runCatching {
                withContext(Dispatchers.IO) {
                    val at = clock()
                    val body = ForensicReport.render(
                        ForensicReport.Input(
                            appVersion = appVersion,
                            generatedAtEpochMillis = at,
                            apps = launchableApps.read(),
                            snapshot = deviceSnapshot.read(),
                        ),
                    )
                    ForensicExport(ForensicReport.fileName(at), body)
                }
            }
            _uiState.update { state ->
                read.fold(
                    onSuccess = { export ->
                        state.copy(forensicBusy = false, forensicExport = export, forensicNote = null)
                    },
                    onFailure = {
                        state.copy(
                            forensicBusy = false,
                            forensicExport = null,
                            forensicNote = "No se pudo armar el informe. No se creó el archivo y no se afirma que el teléfono esté vacío.",
                        )
                    },
                )
            }
        }
    }

    fun consumeForensicExport() {
        _uiState.update { it.copy(forensicExport = null) }
    }

    fun analyzeApp(packageName: String) {
        runAppAnalysis { appAnalysis.analyzeInstalled(packageName) }
    }

    fun analyzeApkFile(uri: String) {
        runAppAnalysis { appAnalysis.analyzeFile(uri) }
    }

    private fun runAppAnalysis(block: () -> AppAnalysis) {
        if (_uiState.value.appReportBusy) return
        _uiState.update {
            it.copy(
                destination = LuminaDestination.AppReport,
                appReport = null,
                appReportBusy = true,
                appReportNote = null,
                appReportExport = null,
            )
        }
        viewModelScope.launch {
            val result = runCatching { withContext(Dispatchers.IO) { block() } }
            _uiState.update { state ->
                result.fold(
                    onSuccess = { state.copy(appReport = it, appReportBusy = false, appReportNote = null) },
                    onFailure = {
                        state.copy(
                            appReport = null,
                            appReportBusy = false,
                            appReportNote = "No se pudo analizar la aplicación. No se afirma nada sobre ella.",
                        )
                    },
                )
            }
        }
    }

    fun exportAppReport(format: AppReportFormat) {
        val analysis = _uiState.value.appReport ?: return
        val input = AppAnalysisReport.Input(appVersion, clock(), analysis)
        _uiState.update {
            it.copy(
                appReportExport = AppReportExport(
                    fileName = AppAnalysisReport.fileName(input, format),
                    mime = format.mime,
                    body = AppAnalysisReport.render(input, format),
                ),
            )
        }
    }

    fun consumeAppReportExport() {
        _uiState.update { it.copy(appReportExport = null) }
    }

    fun openActivity() {
        _uiState.update { it.copy(destination = LuminaDestination.Activity) }
        refreshActivity()
    }

    fun refreshActivity() {
        if (_uiState.value.activity.loading) return
        _uiState.update { it.copy(activity = it.activity.copy(loading = true, note = null)) }
        viewModelScope.launch {
            val result = runCatching {
                withContext(Dispatchers.IO) {
                    val granted = appActivity.accessGranted()
                    granted to if (granted) appActivity.read(ActivityInsights.PERIOD_DAYS) else emptyList()
                }
            }
            _uiState.update { state ->
                result.fold(
                    onSuccess = { (granted, rows) ->
                        state.copy(
                            activity = ActivityState(
                                loading = false,
                                accessGranted = granted,
                                loaded = true,
                                rows = rows,
                                note = null,
                            ),
                        )
                    },
                    onFailure = {
                        state.copy(
                            activity = ActivityState(
                                loading = false,
                                loaded = true,
                                note = "No se pudo leer la actividad. No se afirma nada sobre las aplicaciones.",
                            ),
                        )
                    },
                )
            }
        }
    }

    fun scanSdks() {
        val state = _uiState.value
        if (state.sdkScan.running) return
        val targets = AppInventory.apply(state.apps, AppListFilter.USER).map { it.packageName }
        if (targets.isEmpty()) return
        _uiState.update { it.copy(sdkScan = SdkScanState(running = true, total = targets.size)) }
        viewModelScope.launch {
            val hits = LinkedHashMap<String, List<TrackerHit>>()
            var read = 0
            targets.forEachIndexed { index, packageName ->
                val probe = withContext(Dispatchers.IO) {
                    runCatching { appAnalysis.probeSdks(packageName) }.getOrNull()
                }
                if (probe != null) {
                    if (probe.apkRead) read += 1
                    if (probe.hits.isNotEmpty()) hits[packageName] = probe.hits
                }
                _uiState.update {
                    it.copy(
                        sdkScan = SdkScanState(
                            running = true,
                            done = index + 1,
                            total = targets.size,
                            apkRead = read,
                            hits = hits.toMap(),
                        ),
                    )
                }
            }
            _uiState.update {
                it.copy(
                    sdkScan = SdkScanState(
                        running = false,
                        finished = true,
                        done = targets.size,
                        total = targets.size,
                        apkRead = read,
                        hits = hits.toMap(),
                    ),
                )
            }
        }
    }

    fun openFindings() {
        if (_uiState.value.findings.isEmpty()) return
        _uiState.update { it.copy(destination = LuminaDestination.Findings, selectedId = null) }
    }

    fun openFinding(id: String) {
        _uiState.update { it.copy(destination = LuminaDestination.Detail, selectedId = id) }
    }

    fun onBack() {
        _uiState.update { state ->
            when (state.destination) {
                LuminaDestination.Detail -> state.copy(
                    destination = LuminaDestination.Findings,
                    selectedId = null,
                )
                LuminaDestination.Apps -> state.copy(
                    destination = state.appsReturn,
                    focusedPackage = null,
                )
                LuminaDestination.Activity -> state.copy(destination = LuminaDestination.Apps)
                LuminaDestination.AppReport -> state.copy(
                    destination = LuminaDestination.Apps,
                    appReport = null,
                    appReportBusy = false,
                    appReportNote = null,
                    appReportExport = null,
                )
                LuminaDestination.Findings,
                LuminaDestination.Settings,
                LuminaDestination.Scan,
                -> state.copy(destination = LuminaDestination.Dashboard)
                LuminaDestination.Dashboard -> state
            }
        }
    }
}

private fun logHistory(error: HistoryAccessException) {
    Log.w("LuminaHistory", "${error.failure} ${error.devCauseChain()}")
}

private data class RecordedHistory(
    val recordedAtEpochMillis: Long,
    val comparison: com.lumina.security.core.history.ScanComparison?,
    val note: String?,
    val recovery: HistoryRecovery = HistoryRecovery.None,
)
