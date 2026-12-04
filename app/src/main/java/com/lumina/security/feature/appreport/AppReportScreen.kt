package com.lumina.security.feature.appreport

import android.content.ActivityNotFoundException
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.ExperimentalLayoutApi
import androidx.compose.foundation.layout.FlowRow
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.lumina.security.core.appscan.AppAnalysis
import com.lumina.security.core.appscan.AppFinding
import com.lumina.security.core.appscan.AppSeverity
import com.lumina.security.core.report.AppReportFormat
import com.lumina.security.core.report.ReadableText
import com.lumina.security.data.local.ReportShare
import com.lumina.security.feature.scan.AppReportExport

@OptIn(ExperimentalLayoutApi::class)
@Composable
fun AppReportScreen(
    analysis: AppAnalysis?,
    busy: Boolean,
    note: String?,
    export: AppReportExport?,
    onExport: (AppReportFormat) -> Unit,
    onExportConsumed: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    LaunchedEffect(export) {
        val pending = export ?: return@LaunchedEffect
        try {
            ReportShare.shareAppAnalysis(context, pending.fileName, pending.mime, pending.body)
        } catch (_: ActivityNotFoundException) {
            // El archivo queda en la caché si el sistema no abre el diálogo.
        }
        onExportConsumed()
    }
    if (busy) {
        Text("Leyendo la aplicación. Todo ocurre en este teléfono.", modifier = modifier.padding(16.dp))
        return
    }
    if (analysis == null) {
        Text(note ?: "Sin análisis.", modifier = modifier.padding(16.dp))
        return
    }
    val facts = analysis.facts
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        item {
            Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
                Text(facts.label, style = MaterialTheme.typography.titleLarge)
                Text(
                    ReadableText.withPackageBreaks(facts.packageName),
                    style = MaterialTheme.typography.bodySmall,
                )
                Text(
                    "Versión ${facts.versionName.ifBlank { "sin dato" }} · ${analysis.origin.label}",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        item {
            Text(
                AppSeverity.entries.joinToString(" · ") { "${it.label} ${analysis.count(it)}" },
                style = MaterialTheme.typography.titleSmall,
            )
        }
        item {
            FlowRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Button(onClick = { onExport(AppReportFormat.HTML) }) { Text("Exportar HTML") }
                OutlinedButton(onClick = { onExport(AppReportFormat.JSON) }) { Text("Exportar JSON") }
            }
        }
        if (analysis.findings.isEmpty()) {
            item {
                Text("No se encontró ninguna coincidencia contra las reglas cargadas. Eso no significa que la aplicación sea segura.")
            }
        }
        items(analysis.findings, key = { it.id }) { FindingCard(it) }
        item { FactsCard(analysis) }
        item {
            Text(
                AppAnalysis.LIMITS,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun FindingCard(finding: AppFinding) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp),
        ) {
            SeverityChip(finding.severity)
            Text(finding.title, style = MaterialTheme.typography.titleMedium)
            Text(ReadableText.withPackageBreaks(finding.detail))
            Text(
                "Qué hacer: ${finding.recommendation}",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun SeverityChip(severity: AppSeverity) {
    val (background, foreground) = when (severity) {
        AppSeverity.HIGH -> Color(0xFF8C1D18) to Color.White
        AppSeverity.MEDIUM -> Color(0xFFFDE9B8) to Color(0xFF5C3B00)
        AppSeverity.LOW -> Color(0xFFE0ECEC) to Color(0xFF0F4545)
        AppSeverity.INFO -> Color(0xFFE5E7EB) to Color(0xFF111827)
    }
    Text(
        text = severity.label,
        color = foreground,
        style = MaterialTheme.typography.labelLarge,
        modifier = Modifier
            .background(background, RoundedCornerShape(8.dp))
            .padding(horizontal = 10.dp, vertical = 2.dp),
    )
}

@Composable
private fun FactsCard(analysis: AppAnalysis) {
    val facts = analysis.facts
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(
            Modifier.padding(horizontal = 16.dp, vertical = 12.dp),
            verticalArrangement = Arrangement.spacedBy(4.dp),
        ) {
            Text("Datos del manifiesto", style = MaterialTheme.typography.titleMedium)
            Text("targetSdk ${facts.targetSdk} · minSdk ${if (facts.minSdk > 0) facts.minSdk.toString() else "sin dato"}")
            Text("Permisos pedidos: ${facts.requestedPermissions.size}")
            if (facts.componentsRead) {
                Text("Servicios ${facts.services.size} · receptores ${facts.receivers.size} · proveedores ${facts.providers.size}")
            } else {
                Text("No se pudieron leer los componentes de esta aplicación.")
            }
            Text("Firmante: ${ReadableText.withPackageBreaks(facts.signerSubject ?: "sin dato")}")
            Text("SHA-256 del certificado: ${facts.signerSha256 ?: "sin dato"}", style = MaterialTheme.typography.bodySmall)
            Text(
                if (analysis.apkRead) {
                    "Clases leídas: ${analysis.classesRead} en ${analysis.dexFiles} archivos DEX."
                } else {
                    analysis.apkNote ?: "No se leyó el APK."
                },
            )
        }
    }
}
