package com.lumina.security.feature.findings

import android.content.ActivityNotFoundException
import android.content.Intent
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.lumina.security.core.report.FindingStatus
import com.lumina.security.core.report.ReadableText
import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.history.ScanComparison
import com.lumina.security.core.history.SeverityShift
import com.lumina.security.core.history.StoredFinding
import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.displayName
import com.lumina.security.core.report.ReportFormat
import com.lumina.security.core.report.SettingsTargets
import com.lumina.security.core.report.ScanReport
import com.lumina.security.core.security.RiskScore
import com.lumina.security.core.security.ScoreBand
import com.lumina.security.core.security.ScorePolicy
import com.lumina.security.ui.LuminaPalette
import com.lumina.security.data.local.ReportShare
import com.lumina.security.feature.scan.HistoryRecovery

@Composable
fun FindingsScreen(
    findings: List<Finding>,
    score: RiskScore,
    comparison: ScanComparison?,
    historyNote: String?,
    historyRecovery: HistoryRecovery,
    onKeepUnreadableHistory: () -> Unit,
    onStartNewHistory: () -> Unit,
    onOpenFinding: (String) -> Unit,
    onOpenApp: (String) -> Unit,
    appVersion: String,
    analyzedAtEpochMillis: Long?,
    modifier: Modifier = Modifier,
) {
    if (findings.isEmpty()) {
        Column(modifier = modifier.padding(24.dp)) {
            Text("Todavía no hay un análisis en memoria.")
        }
        return
    }
    val reading = FindingsCopy.read(findings, score)
    var showAnalysis by remember(historyRecovery) {
        mutableStateOf(historyRecovery != HistoryRecovery.None)
    }
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(horizontal = 24.dp, vertical = 32.dp),
        verticalArrangement = Arrangement.spacedBy(20.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(16.dp)) {
                Text(
                    text = reading.headline,
                    style = MaterialTheme.typography.headlineMedium,
                )
                Text(
                    text = reading.scoreLabel,
                    style = MaterialTheme.typography.displayLarge,
                )
                Text(
                    text = reading.bandLabel,
                    style = MaterialTheme.typography.titleMedium,
                    color = bandInk(ScorePolicy.scoreBand(score.score)),
                )
                Text(
                    text = reading.scoreSentence,
                    style = MaterialTheme.typography.bodyLarge,
                )
            }
        }
        items(reading.cards, key = { it.id }) { card ->
            AttentionCardView(card = card, onOpen = { onOpenFinding(card.id) })
        }
        item {
            TextButton(onClick = { showAnalysis = !showAnalysis }) {
                Text(
                    if (showAnalysis) "Ocultar detalle del análisis" else FindingsCopy.ANALYSIS_SECTION,
                )
            }
        }
        if (showAnalysis) {
            item {
                AnalysisDetail(
                    findings = findings,
                    score = score,
                    comparison = comparison,
                    historyNote = historyNote,
                    historyRecovery = historyRecovery,
                    onKeepUnreadableHistory = onKeepUnreadableHistory,
                    onStartNewHistory = onStartNewHistory,
                    appVersion = appVersion,
                    analyzedAtEpochMillis = analyzedAtEpochMillis,
                )
            }
        }
    }
}

@Composable
private fun StatusMark(label: String) {
    val status = FindingStatus.entries.firstOrNull { it.label == label } ?: FindingStatus.UNREAD
    Text(
        text = status.label,
        color = Color(status.foreground),
        style = MaterialTheme.typography.labelLarge,
        modifier = Modifier
            .background(Color(status.background), RoundedCornerShape(8.dp))
            .padding(horizontal = 10.dp, vertical = 4.dp),
    )
}

@Composable
private fun AttentionCardView(card: AttentionCard, onOpen: () -> Unit) {
    val context = LocalContext.current
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(20.dp), verticalArrangement = Arrangement.spacedBy(12.dp)) {
            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(12.dp),
                verticalAlignment = Alignment.CenterVertically,
            ) {
                Text(
                    text = card.title,
                    style = MaterialTheme.typography.titleMedium,
                    modifier = Modifier.weight(1f),
                )
                StatusMark(card.status)
            }
            Text(
                ReadableText.withPackageBreaks("Valor leído: ${card.found}"),
                style = MaterialTheme.typography.bodyLarge,
            )
            Text(card.why, style = MaterialTheme.typography.bodyLarge)
            Text(card.action, style = MaterialTheme.typography.bodyLarge)
            val target = SettingsTargets.forId(card.id)
            if (target != null) {
                Button(
                    onClick = {
                        val intent = Intent(target.intentAction).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                        try {
                            context.startActivity(intent)
                        } catch (_: ActivityNotFoundException) {
                            // La frase de qué hacer sigue en la tarjeta si el sistema no abre esa pantalla.
                        }
                    },
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(target.label)
                }
            }
            TextButton(onClick = onOpen) { Text(FindingsCopy.DETAIL_BUTTON) }
        }
    }
}

@Composable
private fun AnalysisDetail(
    findings: List<Finding>,
    score: RiskScore,
    comparison: ScanComparison?,
    historyNote: String?,
    historyRecovery: HistoryRecovery,
    onKeepUnreadableHistory: () -> Unit,
    onStartNewHistory: () -> Unit,
    appVersion: String,
    analyzedAtEpochMillis: Long?,
) {
    Column(verticalArrangement = Arrangement.spacedBy(12.dp)) {
        Text(FindingsCopy.ANALYSIS_SECTION, style = MaterialTheme.typography.titleLarge)
        Text(score.shownLabel(), style = MaterialTheme.typography.titleMedium)
        ScoreRing(score)
        ContributionBar(
            score = score,
            titles = findings.associate { it.id to it.title },
        )
        CoverageStrip(findings = findings)
        FindingsCopy.methodNotes(score).forEach { note ->
            Text(
                text = note,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        ComparisonBlock(
            findings = findings,
            comparison = comparison,
            historyNote = historyNote,
            historyRecovery = historyRecovery,
            onKeepUnreadableHistory = onKeepUnreadableHistory,
            onStartNewHistory = onStartNewHistory,
        )
        ExportBlock(
            findings = findings,
            score = score,
            appVersion = appVersion,
            analyzedAtEpochMillis = analyzedAtEpochMillis,
        )
    }
}

@Composable
private fun ExportBlock(
    findings: List<Finding>,
    score: RiskScore,
    appVersion: String,
    analyzedAtEpochMillis: Long?,
) {
    val context = LocalContext.current
    val recordedAt = analyzedAtEpochMillis
    var exportNote by remember { mutableStateOf<String?>(null) }
    fun share(format: ReportFormat) {
        if (recordedAt == null) return
        exportNote = runCatching {
            ReportShare.share(
                context,
                ScanReport.from(findings, score, recordedAt, appVersion),
                format,
            )
        }.exceptionOrNull()?.let { "No se pudo abrir el diálogo para compartir." }
    }
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text("Exportar informe", style = MaterialTheme.typography.titleMedium)
        Text(
            text = "Se crea en el teléfono. El diálogo del sistema pregunta con qué app compartirlo. Lúmina no lo envía.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
            TextButton(enabled = recordedAt != null, onClick = { share(ReportFormat.TEXT) }) { Text("Texto") }
            TextButton(enabled = recordedAt != null, onClick = { share(ReportFormat.MARKDOWN) }) { Text("Markdown") }
            TextButton(enabled = recordedAt != null, onClick = { share(ReportFormat.PDF) }) { Text("PDF") }
        }
        exportNote?.let { note ->
            Text(
                text = note,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun ComparisonBlock(
    findings: List<Finding>,
    comparison: ScanComparison?,
    historyNote: String?,
    historyRecovery: HistoryRecovery,
    onKeepUnreadableHistory: () -> Unit,
    onStartNewHistory: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text("Respecto al análisis anterior", style = MaterialTheme.typography.titleMedium)
        if (comparison == null) {
            Text(
                text = historyNote ?: "No hay otro análisis guardado para comparar.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
            HistoryRecoveryActions(
                historyRecovery = historyRecovery,
                onKeepUnreadableHistory = onKeepUnreadableHistory,
                onStartNewHistory = onStartNewHistory,
            )
            return
        }
        Text(
            text = "Análisis anterior del ${comparison.previous.dateLabel()}.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(comparison.summary(), style = MaterialTheme.typography.bodyMedium)
        comparison.appeared.forEach { stored ->
            Text("Apareció ${titleFor(stored, findings)}.")
        }
        comparison.resolved.forEach { stored ->
            Text("Resuelto ${titleFor(stored, findings)}.")
        }
        comparison.severityChanged.forEach { shift ->
            Text(shiftText(shift, findings))
        }
        val noMovement = comparison.appeared.isEmpty() &&
            comparison.resolved.isEmpty() &&
            comparison.severityChanged.isEmpty()
        if (noMovement) {
            Text(
                text = if (comparison.comparable) {
                    "Ningún hallazgo apareció, se resolvió o cambió de severidad."
                } else {
                    "Ningún hallazgo presente en los dos análisis cambió de severidad."
                },
                style = MaterialTheme.typography.bodyMedium,
            )
        }
        if (historyNote != null) {
            Text(
                text = historyNote,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        HistoryRecoveryActions(
            historyRecovery = historyRecovery,
            onKeepUnreadableHistory = onKeepUnreadableHistory,
            onStartNewHistory = onStartNewHistory,
        )
    }
}

private fun titleFor(stored: StoredFinding, findings: List<Finding>): String =
    findings.firstOrNull { it.id == stored.id }?.title ?: "Una comprobación"

private fun shiftText(shift: SeverityShift, findings: List<Finding>): String {
    val title = findings.firstOrNull { it.id == shift.id }?.title ?: "Una comprobación"
    return "$title: de ${shift.before.displayName()} a ${shift.after.displayName()}."
}

@Composable
private fun HistoryRecoveryActions(
    historyRecovery: HistoryRecovery,
    onKeepUnreadableHistory: () -> Unit,
    onStartNewHistory: () -> Unit,
) {
    if (historyRecovery == HistoryRecovery.None) return
    if (historyRecovery == HistoryRecovery.Choose) {
        TextButton(onClick = onKeepUnreadableHistory) {
            Text("Conservar el archivo ilegible")
        }
    }
    Button(onClick = onStartNewHistory) {
        Text("Iniciar un historial nuevo")
    }
}

@Composable
fun FindingDetailScreen(
    finding: Finding?,
    score: RiskScore,
    onOpenApp: (String) -> Unit = {},
    modifier: Modifier = Modifier,
) {
    if (finding == null) {
        Column(modifier.padding(24.dp)) {
            Text("Ese hallazgo ya no está en memoria.")
        }
        return
    }
    val lines = FindingsCopy.technicalLines(finding, score)
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Text(finding.title, style = MaterialTheme.typography.headlineSmall)
        }
        items(lines, key = { it.label }) { line ->
            DetailBlock(line.label, line.value)
        }
        if (finding.id == CheckId.NOTIFICATION_LISTENERS || finding.id == CheckId.DEVICE_ADMINS) {
            item {
                Column {
                    AppInventory.packagesInEvidence(finding.evidence).forEach { packageName ->
                        TextButton(onClick = { onOpenApp(packageName) }) {
                            Text(ReadableText.withPackageBreaks("Ver $packageName"))
                        }
                    }
                }
            }
        }
        if (finding.id == CheckId.DEVICE_ADMINS) {
            item {
                val context = LocalContext.current
                Button(onClick = {
                    val intent = Intent("android.settings.DEVICE_ADMIN_SETTINGS")
                        .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                    try {
                        context.startActivity(intent)
                    } catch (_: ActivityNotFoundException) {
                        // El texto de corrección sigue en pantalla si el sistema no abre esa vista.
                    }
                }) {
                    Text("Abrir administradores del dispositivo")
                }
            }
        }
    }
}

@Composable
private fun DetailBlock(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(label, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.onSurfaceVariant)
        Text(ReadableText.withPackageBreaks(value), style = MaterialTheme.typography.bodyLarge)
    }
}
