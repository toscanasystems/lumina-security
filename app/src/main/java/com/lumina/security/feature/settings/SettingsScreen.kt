package com.lumina.security.feature.settings

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import com.lumina.security.core.history.ScanRecord
import com.lumina.security.feature.scan.ForensicExport
import com.lumina.security.core.report.ReportFormat
import com.lumina.security.core.report.ScanReport
import com.lumina.security.core.security.ProductLimits
import com.lumina.security.core.security.ScorePolicy
import com.lumina.security.core.security.SecurityPolicy
import com.lumina.security.data.local.ReportShare
import com.lumina.security.domain.HistoryStock
import com.lumina.security.domain.archiveLine
import com.lumina.security.domain.confirmText
import com.lumina.security.ui.ToscanaCredit

@Composable
fun SettingsScreen(
    historyStock: HistoryStock,
    historyRecords: List<ScanRecord>,
    historyErasePrompt: Boolean,
    historyEraseNote: String?,
    onRequestHistoryErase: () -> Unit,
    onConfirmHistoryErase: () -> Unit,
    onDismissHistoryErase: () -> Unit,
    forensicExport: ForensicExport?,
    forensicBusy: Boolean,
    forensicNote: String?,
    onExportForensic: () -> Unit,
    onExportConsumed: () -> Unit,
    modifier: Modifier = Modifier,
) {
    val context = LocalContext.current
    LaunchedEffect(forensicExport) {
        val export = forensicExport ?: return@LaunchedEffect
        try {
            ReportShare.shareForensic(context, export.fileName, export.body)
        } catch (_: ActivityNotFoundException) {
            // El archivo queda en la caché si el sistema no abre el diálogo.
        }
        onExportConsumed()
    }
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Section(
                title = "Qué hace",
                body = "Lúmina revisa doce ajustes del propio teléfono. Quién puede verte: aplicaciones suscritas a las notificaciones, administradores activos del dispositivo, y la combinación de VPN activa con certificado de usuario. Salud del dispositivo: versión de Android, parche de seguridad, bloqueo de pantalla, opciones de desarrollador, depuración ADB, VPN activa, certificados de usuario, servicios de accesibilidad y la combinación de opciones de desarrollador con depuración inalámbrica. La comparación contra indicadores conocidos no es una de esas comprobaciones y no suma puntos.",
            )
        }
        item {
            Section(
                title = "Qué no hace",
                body = ProductLimits.NOT_A_MALWARE_SCAN +
                    " No lee mensajes, cámara, micrófono, contactos ni ubicación. La pantalla Aplicaciones lista los paquetes que la visibilidad declarada deja ver: nombre, instalador, fechas y permisos concedidos por grupo. No lee sus datos, no puntúa y esos nombres no entran al historial. Solo si lo pides, abre el APK de una aplicación para buscar SDKs o analizar su manifiesto; nada de eso sale del teléfono.",
            )
        }
        item {
            Section(
                title = "Privacidad",
                body = "No hay telemetría, publicidad ni rastreadores. El análisis no sale del dispositivo. ${ProductLimits.HISTORY_NOTE} Desde esta pantalla se puede borrar el historial guardado, el archivo activo y los archivados, después de confirmar. El informe de un análisis se arma en el teléfono, en texto, Markdown o PDF, y solo sale si quien usa el teléfono lo comparte con el diálogo del sistema. El informe forense también se arma aquí y solo sale por ese diálogo. La copia de seguridad está desactivada. ACCESS_NETWORK_STATE es normal y se concede al instalar: solo permite ver si la red activa usa transporte VPN. No muestra el tráfico. El acceso de uso (PACKAGE_USAGE_STATS) lo concedes tú en Ajustes, es opcional y solo sirve para Actividad reciente. ${ProductLimits.VPN_ACTIVE_NETWORK_LIMIT}",
            )
        }
        item {
            Section(
                title = "Cómo leer un hallazgo",
                body = "La pantalla del análisis muestra el hecho y la puntuación. El método y los números internos están en Detalle del análisis. Cada resultado trae severidad, confianza, exposición, evidencia, explicación, corrección y limitaciones. ${ProductLimits.SCORE_NOTE} La suma interna queda en el desglose. Los pesos se revisaron el ${SecurityPolicy.REVIEWED_ON}.",
            )
        }
        item {
            ForensicSection(
                busy = forensicBusy,
                note = forensicNote,
                onExport = onExportForensic,
            )
        }
        if (historyRecords.isNotEmpty()) {
            item {
                HistoryReports(records = historyRecords)
            }
        }
        if (historyStock.offersErase || historyEraseNote != null) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Historial", style = MaterialTheme.typography.titleMedium)
                    Text(historyStock.archiveLine(), style = MaterialTheme.typography.bodyLarge)
                    if (historyStock.offersErase) {
                        Text(historyStock.confirmText(), style = MaterialTheme.typography.bodyLarge)
                        TextButton(onClick = onRequestHistoryErase) {
                            Text("Borrar historial")
                        }
                    }
                    historyEraseNote?.let { note ->
                        Text(
                            text = note,
                            style = MaterialTheme.typography.bodyMedium,
                            color = MaterialTheme.colorScheme.onSurfaceVariant,
                        )
                    }
                }
            }
        }
        item {
            Section(
                title = "Licencia",
                body = "Lúmina es de código abierto, Apache-2.0. Orientación informativa: no sustituye una revisión profesional del dispositivo.",
            )
        }
        item {
            CompanySection()
        }
    }
    if (historyErasePrompt) {
        AlertDialog(
            onDismissRequest = onDismissHistoryErase,
            title = { Text("Borrar historial") },
            text = { Text(historyStock.confirmText()) },
            confirmButton = {
                TextButton(onClick = onConfirmHistoryErase) {
                    Text("Borrar")
                }
            },
            dismissButton = {
                TextButton(onClick = onDismissHistoryErase) {
                    Text("Cancelar")
                }
            },
        )
    }
}

@Composable
private fun ForensicSection(
    busy: Boolean,
    note: String?,
    onExport: () -> Unit,
) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Análisis forense", style = MaterialTheme.typography.titleMedium)
        Text(
            text = "Genera un JSON con las aplicaciones de usuario y los ajustes ya leídos: parche, bloqueo, depuración, accesibilidad, administradores y certificados. El archivo lleva la fecha en el nombre y se entrega al diálogo de compartir. No sale del teléfono por sí solo.",
            style = MaterialTheme.typography.bodyLarge,
        )
        TextButton(onClick = onExport, enabled = !busy) {
            Text(if (busy) "Preparando el archivo" else "Exportar para análisis forense")
        }
        note?.let { message ->
            Text(
                text = message,
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
    }
}

@Composable
private fun HistoryReports(records: List<ScanRecord>) {
    val context = LocalContext.current
    Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
        Text("Informes guardados", style = MaterialTheme.typography.titleMedium)
        Text(
            text = "Salen del historial. El valor leído va en cada línea. Los nombres de paquete no se guardan.",
            style = MaterialTheme.typography.bodyMedium,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        records.forEach { record ->
            Column {
                Text(
                    "${record.dateLabel()} · ${record.visibleScore} de ${ScorePolicy.MAX_SCORE}",
                    style = MaterialTheme.typography.bodyLarge,
                )
                Row {
                    TextButton(onClick = {
                        ReportShare.share(context, ScanReport.fromHistory(record), ReportFormat.TEXT)
                    }) { Text("Texto") }
                    TextButton(onClick = {
                        ReportShare.share(context, ScanReport.fromHistory(record), ReportFormat.MARKDOWN)
                    }) { Text("Markdown") }
                    TextButton(onClick = {
                        ReportShare.share(context, ScanReport.fromHistory(record), ReportFormat.PDF)
                    }) { Text("PDF") }
                }
            }
        }
    }
}

@Composable
private fun CompanySection() {
    val context = LocalContext.current
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text("Quién la desarrolla", style = MaterialTheme.typography.titleMedium)
        LinkLine(context, "Desarrollado por ${ToscanaCredit.NAME}", ToscanaCredit.SITE)
        Text(ToscanaCredit.ADDRESS, style = MaterialTheme.typography.bodyLarge)
        LinkLine(context, "Política de Privacidad", ToscanaCredit.PRIVACY)
        LinkLine(context, "Términos de Servicio", ToscanaCredit.TERMS)
        LinkLine(context, "Eliminación de Datos", ToscanaCredit.DELETION)
        LinkLine(context, "Repositorio de Lúmina", ToscanaCredit.REPOSITORY)
    }
}

@Composable
private fun LinkLine(context: android.content.Context, label: String, url: String) {
    TextButton(onClick = {
        val intent = Intent(Intent.ACTION_VIEW, Uri.parse(url)).addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        try {
            context.startActivity(intent)
        } catch (_: ActivityNotFoundException) {
            // El texto del enlace sigue en la pantalla.
        }
    }) {
        Text(label)
    }
}

@Composable
private fun Section(title: String, body: String) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, style = MaterialTheme.typography.titleMedium)
        Text(body, style = MaterialTheme.typography.bodyLarge)
    }
}
