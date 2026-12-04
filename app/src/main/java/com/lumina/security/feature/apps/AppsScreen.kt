package com.lumina.security.feature.apps

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.provider.Settings
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.widthIn
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.lazy.rememberLazyListState
import androidx.compose.material3.Button
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import com.lumina.security.core.report.ReadableText
import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.apps.AppListFilter
import com.lumina.security.core.apps.AppListRow
import com.lumina.security.core.apps.AppSight
import com.lumina.security.core.apps.AppTag
import com.lumina.security.core.report.visibleHeading
import com.lumina.security.core.indicators.IndicatorAssessment
import com.lumina.security.core.indicators.IndicatorCheck
import com.lumina.security.core.indicators.KnownIndicators
import com.lumina.security.core.indicators.KnownTrackers
import com.lumina.security.core.indicators.ObservedApp
import com.lumina.security.core.indicators.TrackerAssessment
import com.lumina.security.core.indicators.KnownStalkerware
import com.lumina.security.core.indicators.StalkerwareCheck
import com.lumina.security.core.indicators.TrackerCheck
import com.lumina.security.feature.scan.SdkScanState
import java.text.DateFormat
import java.util.Date

@Composable
fun AppsScreen(
    apps: List<AppSight>,
    loaded: Boolean,
    note: String?,
    filter: AppListFilter,
    recentOnly: Boolean,
    focusedPackage: String?,
    onFilter: (AppListFilter) -> Unit,
    onRecent: (Boolean) -> Unit,
    sdkScan: SdkScanState = SdkScanState(),
    onAnalyze: (String) -> Unit = {},
    onPickApk: () -> Unit = {},
    onScanSdks: () -> Unit = {},
    onOpenActivity: () -> Unit = {},
    nowMillis: Long = System.currentTimeMillis(),
    modifier: Modifier = Modifier,
) {
    val indicators = IndicatorCheck.assess(
        AppInventory.apply(apps, AppListFilter.USER).map { it.packageName },
        KnownIndicators.entries,
    )
    val trackers = TrackerCheck.assess(
        apps.map { ObservedApp(it.packageName, emptyList(), apkRead = false) },
        KnownTrackers.entries,
    )
    val matched = AppInventory.apply(apps, filter)
    val recent = AppInventory.installedSince(matched, nowMillis)
    val rows = AppInventory.rows(matched, nowMillis, recentOnly)
    val self = if (filter == AppListFilter.ALL) AppInventory.self(apps) else emptyList()
    val listState = rememberLazyListState()
    val focusInRows = rows.indexOfFirst { it is AppListRow.Entry && it.app.packageName == focusedPackage }
    val focusInSelf = self.indexOfFirst { it.packageName == focusedPackage }
    val scrollTo = when {
        focusInRows >= 0 -> focusInRows + 2
        focusInSelf >= 0 -> rows.size + focusInSelf + 2
        else -> -1
    }
    LaunchedEffect(focusedPackage, filter, rows.size) {
        if (scrollTo >= 0) listState.animateScrollToItem(scrollTo)
    }
    Column(modifier = modifier.fillMaxSize()) {
        Text(
            text = discreetNotes(indicatorNote(indicators), trackerNote(trackers)) + " " + stalkerwareLine(apps),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
            modifier = Modifier.padding(start = 16.dp, end = 16.dp, top = 16.dp),
        )
        ActionRow(
            sdkScan = sdkScan,
            canScan = loaded && AppInventory.count(apps, AppListFilter.USER) > 0,
            onPickApk = onPickApk,
            onScanSdks = onScanSdks,
            onOpenActivity = onOpenActivity,
        )
        FilterRow(
            apps = apps,
            filter = filter,
            recentOnly = recentOnly,
            recentCount = recent.size,
            onFilter = onFilter,
            onRecent = onRecent,
        )
        LazyColumn(
            state = listState,
            modifier = Modifier
                .fillMaxWidth()
                .weight(1f),
            contentPadding = PaddingValues(16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp),
        ) {
        if (!loaded) {
            item { Text("Leyendo las aplicaciones que el sistema deja ver.") }
        }
        if (note != null) {
            item { Text(note) }
        }
        if (loaded && focusedPackage != null && apps.none { it.packageName == focusedPackage }) {
            item {
                MissingApp(packageName = focusedPackage)
            }
        }
        if (loaded && note == null && rows.isEmpty() && self.isEmpty()) {
            item { Text("Ninguna aplicación de esta lista entra en el filtro.") }
        }
        items(rows, key = { row ->
            when (row) {
                AppListRow.RecentHeading -> "recent-heading"
                AppListRow.OlderHeading -> "older-heading"
                is AppListRow.Entry -> row.app.packageName
            }
        }) { row ->
            when (row) {
                AppListRow.RecentHeading -> visibleHeading(AppInventory.RECENT_HEADING, 1)?.let { GroupHeading(it) }
                AppListRow.OlderHeading -> visibleHeading(AppInventory.OLDER_HEADING, 1)?.let { GroupHeading(it) }
                is AppListRow.Entry -> AppRow(
                    app = row.app,
                    highlighted = row.app.packageName == focusedPackage,
                    indicatorHits = IndicatorCheck.hitsFor(row.app.packageName, indicators),
                trackerHits = TrackerCheck.hitsFor(row.app.packageName, trackers) +
                        sdkScan.hits[row.app.packageName].orEmpty(),
                    onAnalyze = onAnalyze,
                )
            }
        }
        items(self, key = { "self-${it.packageName}" }) { app ->
            AppRow(
                app = app,
                highlighted = app.packageName == focusedPackage,
                indicatorHits = IndicatorCheck.hitsFor(app.packageName, indicators),
                trackerHits = TrackerCheck.hitsFor(app.packageName, trackers) +
                    sdkScan.hits[app.packageName].orEmpty(),
                onAnalyze = onAnalyze,
            )
        }
        }
    }
}

@Composable
private fun MissingApp(packageName: String) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Esta aplicación no está entre las lanzables que el sistema deja ver.")
        Text(packageName, style = MaterialTheme.typography.bodySmall)
        SettingsButton(packageName)
    }
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun ActionRow(
    sdkScan: SdkScanState,
    canScan: Boolean,
    onPickApk: () -> Unit,
    onScanSdks: () -> Unit,
    onOpenActivity: () -> Unit,
) {
    Column(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 4.dp),
    ) {
        FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(onClick = onPickApk) { Text("Analizar un APK") }
            TextButton(onClick = onOpenActivity) { Text("Actividad reciente") }
            TextButton(onClick = onScanSdks, enabled = canScan && !sdkScan.running) {
                Text("Buscar SDKs en las apps de usuario")
            }
        }
        sdkScanLine(sdkScan)?.let {
            Text(
                text = it,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

fun stalkerwareLine(apps: List<AppSight>): String {
    val entries = KnownStalkerware.entries
    if (entries.none { StalkerwareCheck.accepts(it) }) return KnownStalkerware.EMPTY_NOTE
    val matched = apps.count { StalkerwareCheck.matchPackage(it.packageName, entries).isNotEmpty() }
    val head = if (matched == 0) {
        KnownStalkerware.NONE_NOTE
    } else {
        "$matched aplicaciones coinciden con la lista de stalkerware. ${KnownStalkerware.MATCH_NOTE}"
    }
    return "$head Fuente: ${KnownStalkerware.SOURCE}, lista del ${KnownStalkerware.LISTED_ON}. ${KnownStalkerware.HIDDEN_NOTE}"
}

fun sdkScanLine(scan: SdkScanState): String? = when {
    scan.running -> "Leyendo APK: ${scan.done} de ${scan.total}."
    scan.finished && scan.apkRead == 0 -> "No se pudo leer ningún APK. No se afirma que no haya SDKs."
    scan.finished && scan.hits.isEmpty() ->
        "Se leyeron ${scan.apkRead} de ${scan.total} APK. ${KnownTrackers.NONE_NOTE}"
    scan.finished ->
        "Se leyeron ${scan.apkRead} de ${scan.total} APK. ${scan.hits.size} aplicaciones tienen algún SDK de la lista. " +
            "${KnownTrackers.MATCH_NOTE}"
    else -> null
}

@OptIn(ExperimentalLayoutApi::class)
@Composable
private fun FilterRow(
    apps: List<AppSight>,
    filter: AppListFilter,
    recentOnly: Boolean,
    recentCount: Int,
    onFilter: (AppListFilter) -> Unit,
    onRecent: (Boolean) -> Unit,
) {
    FlowRow(
        modifier = Modifier
            .fillMaxWidth()
            .padding(horizontal = 16.dp, vertical = 8.dp),
        horizontalArrangement = Arrangement.spacedBy(8.dp),
        verticalArrangement = Arrangement.spacedBy(8.dp),
    ) {
        AppInventory.filterOrder.forEach { item ->
            FilterChip(
                label = "${item.label()} ${AppInventory.count(apps, item)}",
                selected = item == filter,
                onClick = { onFilter(item) },
            )
        }
        FilterChip(
            label = "Últimos 30 días $recentCount",
            selected = recentOnly,
            onClick = { onRecent(!recentOnly) },
        )
    }
}

@Composable
private fun FilterChip(label: String, selected: Boolean, onClick: () -> Unit) {
    val text = @Composable {
        Text(
            text = label,
            softWrap = false,
            maxLines = 1,
            overflow = TextOverflow.Visible,
        )
    }
    if (selected) {
        Button(onClick = onClick, modifier = Modifier.widthIn(min = 48.dp)) { text() }
    } else {
        TextButton(onClick = onClick, modifier = Modifier.widthIn(min = 48.dp)) { text() }
    }
}

fun appSummaryLine(app: AppSight): String {
    val installer = app.installerPackage?.takeIf { it.isNotBlank() } ?: "Sin instalador conocido"
    return "${app.label} · $installer · ${compactPermissions(app)}"
}

fun compactPermissions(app: AppSight): String {
    val groups = AppInventory.permissionGroups(app)
    if (groups.isEmpty()) return "sin permisos sensibles"
    return groups.joinToString(", ")
}

fun discreetNotes(indicator: String, tracker: String): String =
    listOf(AppInventory.VISIBILITY_NOTE, indicator, tracker, KnownTrackers.UNREAD_NOTE)
        .distinct()
        .joinToString(" ")

@Composable
private fun AppRow(
    app: AppSight,
    highlighted: Boolean,
    indicatorHits: List<com.lumina.security.core.indicators.IndicatorHit> = emptyList(),
    trackerHits: List<com.lumina.security.core.indicators.TrackerHit> = emptyList(),
    onAnalyze: (String) -> Unit = {},
) {
    val stalkerware = StalkerwareCheck.matchPackage(app.packageName, KnownStalkerware.entries)
    var open by remember(app.packageName, highlighted) { mutableStateOf(highlighted) }
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            Modifier
                .fillMaxWidth()
                .clickable { open = !open }
                .padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text(app.label, style = MaterialTheme.typography.titleMedium)
            Text(
                text = ReadableText.withPackageBreaks(appSummaryLine(app).substringAfter(" · ")),
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            if (open) {
                Text(app.packageName, style = MaterialTheme.typography.bodySmall)
                Text(tagLine(app))
                if (app.versionName.isNotBlank() || app.versionCode != 0L) {
                    Text("Versión: ${app.versionName} (${app.versionCode})")
                }
                Text("Instalada: ${formatEpoch(app.firstInstallTime)}")
                Text("Actualizada: ${formatEpoch(app.lastUpdateTime)}")
                indicatorHits.forEach { hit ->
                    Text(hit.family)
                    Text(hit.source, style = MaterialTheme.typography.bodySmall)
                    Text(KnownIndicators.MATCH_NOTE)
                }
                stalkerware.forEach { match ->
                    Text(match.family, color = MaterialTheme.colorScheme.error)
                    Text("Coincide por ${match.via.label}.", style = MaterialTheme.typography.bodySmall)
                    Text(match.source, style = MaterialTheme.typography.bodySmall)
                    Text(KnownStalkerware.MATCH_NOTE)
                }
                trackerHits.distinctBy { it.sdkName }.forEach { hit ->
                    Text(hit.sdkName)
                    Text(hit.category, style = MaterialTheme.typography.bodySmall)
                    Text(hit.source, style = MaterialTheme.typography.bodySmall)
                    Text(KnownTrackers.MATCH_NOTE)
                }
                if (highlighted) {
                    Text(
                        "Desde Quién puede verte",
                        color = MaterialTheme.colorScheme.onSurfaceVariant,
                        style = MaterialTheme.typography.labelLarge,
                    )
                }
                TextButton(onClick = { onAnalyze(app.packageName) }) {
                    Text("Analizar esta aplicación")
                }
                SettingsButton(app.packageName)
            }
        }
    }
}

@Composable
private fun GroupHeading(text: String) {
    Text(
        text = text,
        style = MaterialTheme.typography.titleSmall,
        color = MaterialTheme.colorScheme.onSurface,
    )
}

@Composable
private fun SettingsButton(packageName: String) {
    val context = LocalContext.current
    TextButton(onClick = {
        val intent = Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS)
            .setData(Uri.parse("package:$packageName"))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            context.startActivity(intent)
        } catch (_: ActivityNotFoundException) {
            // La fila sigue en pantalla si el sistema no abre el detalle.
        }
    }) {
        Text("Abrir ajustes")
    }
}

private fun indicatorNote(assessment: IndicatorAssessment): String = when (assessment) {
    IndicatorAssessment.NoneLoaded -> KnownIndicators.EMPTY_NOTE
    is IndicatorAssessment.Checked ->
        if (assessment.hits.isEmpty()) KnownIndicators.NONE_NOTE else KnownIndicators.MATCH_NOTE
}

private fun trackerNote(assessment: TrackerAssessment): String = when (assessment) {
    TrackerAssessment.NoneLoaded -> KnownTrackers.EMPTY_NOTE
    is TrackerAssessment.Checked ->
        if (assessment.hits.isEmpty()) KnownTrackers.NONE_NOTE else KnownTrackers.MATCH_NOTE
}

private fun tagLine(app: AppSight): String {
    if (AppTag.SELF in app.tags) return AppTag.SELF.label()
    return listOf(AppTag.SYSTEM, AppTag.STORE, AppTag.USER)
        .filter { it in app.tags }
        .joinToString(", ") { it.label() }
}

private fun formatEpoch(epochMillis: Long): String {
    if (epochMillis <= 0L) return "Fecha no disponible"
    return DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(epochMillis))
}
