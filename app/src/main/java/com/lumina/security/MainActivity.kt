package com.lumina.security

import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.lifecycle.viewmodel.compose.viewModel
import com.lumina.security.data.local.AesGcmHistoryCipher
import com.lumina.security.data.local.AndroidAppActivitySource
import com.lumina.security.data.local.AndroidAppAnalysisSource
import com.lumina.security.data.local.AndroidDeviceSnapshotSource
import com.lumina.security.data.local.AndroidLaunchableAppsSource
import com.lumina.security.data.local.AndroidHistoryKey
import com.lumina.security.data.local.FileScanHistoryStore
import com.lumina.security.data.local.UnavailableHistoryCipher
import com.lumina.security.domain.ScanDeviceUseCase
import com.lumina.security.domain.devCauseChain
import java.io.File
import com.lumina.security.feature.scan.ScanViewModel
import com.lumina.security.ui.LuminaHost
import com.lumina.security.ui.LuminaTheme

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        enableEdgeToEdge()
        val snapshotSource = AndroidDeviceSnapshotSource(applicationContext)
        val scanDevice = ScanDeviceUseCase(snapshotSource)
        val historyCipher = try {
            AesGcmHistoryCipher(AndroidHistoryKey.getOrCreate())
        } catch (error: Exception) {
            Log.w("LuminaHistory", "KEY_UNAVAILABLE ${error.devCauseChain()}")
            UnavailableHistoryCipher()
        }
        val history = FileScanHistoryStore(
            file = File(filesDir, "scan-history.bin"),
            cipher = historyCipher,
        )
        setContent {
            LuminaTheme {
                val viewModel: ScanViewModel = viewModel {
                    ScanViewModel(
                        scanDevice = scanDevice,
                        history = history,
                        appVersion = BuildConfig.VERSION_NAME,
                        launchableApps = AndroidLaunchableAppsSource(applicationContext),
                        deviceSnapshot = snapshotSource,
                        appAnalysis = AndroidAppAnalysisSource(applicationContext),
                        appActivity = AndroidAppActivitySource(applicationContext),
                    )
                }
                LuminaHost(viewModel)
            }
        }
    }
}
