package com.lumina.security.feature.findings

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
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
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lumina.security.core.apps.AppInventory
import com.lumina.security.core.history.ScanComparison
import com.lumina.security.core.history.label
import android.content.ActivityNotFoundException
import android.content.Intent
import androidx.compose.ui.platform.LocalContext
import com.lumina.security.core.model.CheckId
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.Severity
import com.lumina.security.core.model.displayName
import com.lumina.security.core.model.listSectionNote
import com.lumina.security.core.model.listSectionTitle
import com.lumina.security.core.model.needsAttention
import com.lumina.security.core.report.PrivacyHeadline
import com.lumina.security.core.report.ReportFormat
import com.lumina.security.core.report.ScanReport
import com.lumina.security.core.security.ProductLimits
import com.lumina.security.core.security.RiskScore
import com.lumina.security.core.security.ScorePolicy
import com.lumina.security.data.local.ReportShare
import com.lumina.security.feature.scan.HistoryRecovery

private val severityGroups = listOf(
    Severity.HIGH,
    Severity.MEDIUM,
    Severity.LOW,
    Severity.INFO,
    Severity.OK,
)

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
    val attention = findings.count { it.needsAttention() }
    val layers = listOf(
        "Quién puede verte" to findings.filter { it.id.startsWith("privacy.") },
        "Salud del dispositivo" to findings.filter { !it.id.startsWith("privacy.") },
    ).filter { it.second.isNotEmpty() }
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            ScoreHeader(
                score = score,
                findings = findings,
                attention = attention,
                total = findings.size,
            )
        }
        item {
            ExportBlock(
                findings = findings,
                score = score,
                appVersion = appVersion,
                analyzedAtEpochMillis = analyzedAtEpochMillis,
            )
        }
        item {
            ComparisonBlock(
                comparison = comparison,
                historyNote = historyNote,
                historyRecovery = historyRecovery,
                onKeepUnreadableHistory = onKeepUnreadableHistory,
                onStartNewHistory = onStartNewHistory,
            )
        }
        layers.forEach { (layer, layerFindings) ->
            item(key = "layer-$layer") {
                Text(layer, style = MaterialTheme.typography.titleLarge)
            }
            severityGroups.map { severity ->
                severity to layerFindings.filter { it.severity == severity }.sortedBy { it.id }
            }.filter { it.second.isNotEmpty() }.forEach { (severity, group) ->
                item(key = "group-$layer-${severity.name}") {
                    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(
                            text = severity.listSectionTitle(),
                            style = MaterialTheme.typography.titleMedium,
                        )
                        severity.listSectionNote()?.let { note ->
                            Text(
                                text = note,
                                style = MaterialTheme.typography.bodySmall,
                                color = MaterialTheme.colorScheme.onSurfaceVariant,
                            )
                        }
                    }
                }
                items(group, key = { it.id }) { finding ->
                    FindingRow(
                        finding = finding,
                        points = score.pointsFor(finding.id),
                        onClick = { onOpenFinding(finding.id) },
                        onOpenApp = onOpenApp,
                    )
                }
            }
        }
    }
}

@Composable
private fun ScoreHeader(
    score: RiskScore,
    findings: List<Finding>,
    attention: Int,
    total: Int,
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(
            text = PrivacyHeadline.fromFindings(findings),
            style = MaterialTheme.typography.titleMedium,
        )
        Text("Puntuación de configuración", style = MaterialTheme.typography.titleMedium)
        ScoreRing(score)
        ContributionBar(
            score = score,
            titles = findings.associate { it.id to it.title },
        )
        CoverageStrip(findings = findings)
        Text(
            text = ProductLimits.SCORE_NOTE,
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = score.internalSumLabel(),
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = "El anillo muestra ese porcentaje y el nombre de la banda. El color no es el único dato: el número y la etiqueta van escritos.",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (score.score > ScorePolicy.MAX_SCORE) {
            Text(
                text = "El cálculo superó el máximo teórico. Eso es un error de la escala, no una lectura del teléfono.",
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        Text(
            text = ProductLimits.VPN_ACTIVE_NETWORK_LIMIT,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Text(
            text = if (attention == 0) {
                "Ninguna de las $total comprobaciones pidió atención."
            } else {
                "$attention de $total comprobaciones piden atención."
            },
            style = MaterialTheme.typography.bodyMedium,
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
        if (comparison.comparable) {
            comparison.appeared.forEach { finding ->
                Text("Apareció ${finding.id}: ${finding.severity.displayName()}, aporte ${finding.points}.")
            }
            comparison.resolved.forEach { finding ->
                Text("Resuelto ${finding.id}: estaba en ${finding.severity.displayName()}.")
            }
        }
        comparison.severityChanged.forEach { shift ->
            Text("Cambió ${shift.label()}.")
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
private fun FindingRow(
    finding: Finding,
    points: Int,
    onClick: () -> Unit,
    onOpenApp: (String) -> Unit,
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick),
    ) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(6.dp)) {
            Text(finding.title, style = MaterialTheme.typography.titleMedium)
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                Text(
                    text = finding.severity.displayName(),
                    color = MaterialTheme.colorScheme.primary,
                    style = MaterialTheme.typography.labelLarge,
                )
                Text(
                    text = "Confianza ${finding.confidence.displayName().lowercase()}",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
                Text(
                    text = "Aporta $points",
                    style = MaterialTheme.typography.labelLarge,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
            Text(
                text = finding.evidence,
                style = MaterialTheme.typography.bodyMedium,
            )
            if (finding.id == CheckId.NOTIFICATION_LISTENERS || finding.id == CheckId.DEVICE_ADMINS) {
                AppInventory.packagesInEvidence(finding.evidence).forEach { packageName ->
                    TextButton(onClick = { onOpenApp(packageName) }) {
                        Text("Ver $packageName")
                    }
                }
            }
        }
    }
}

@Composable
fun FindingDetailScreen(
    finding: Finding?,
    score: RiskScore,
    modifier: Modifier = Modifier,
) {
    if (finding == null) {
        Column(modifier.padding(24.dp)) {
            Text("Ese hallazgo ya no está en memoria.")
        }
        return
    }
    val contribution = score.contributions.firstOrNull { it.findingId == finding.id }
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Text(finding.title, style = MaterialTheme.typography.headlineSmall)
            Text("Identificador: ${finding.id}", style = MaterialTheme.typography.bodySmall)
        }
        item { DetailBlock("Severidad", finding.severity.displayName()) }
        item { DetailBlock("Confianza", finding.confidence.displayName()) }
        item { DetailBlock("Exposición", finding.exposure.displayName()) }
        item {
            val formula = if (contribution == null) {
                "Este hallazgo no entró en la suma."
            } else {
                "${contribution.impact} × ${contribution.exposure} × ${contribution.confidencePercent} % = ${contribution.points} puntos de suma interna."
            }
            DetailBlock("Aporte", formula)
        }
        item { DetailBlock("Evidencia", finding.evidence) }
        item { DetailBlock("Explicación", finding.explanation) }
        item { DetailBlock("Corrección", finding.remediation) }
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
        item { DetailBlock("Limitaciones", finding.limitations) }
    }
}

@Composable
private fun DetailBlock(label: String, value: String) {
    Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
        Text(label, style = MaterialTheme.typography.labelLarge, color = MaterialTheme.colorScheme.primary)
        Text(value, style = MaterialTheme.typography.bodyLarge)
    }
}
