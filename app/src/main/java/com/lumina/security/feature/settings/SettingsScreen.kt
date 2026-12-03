package com.lumina.security.feature.settings

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import com.lumina.security.core.security.ProductLimits
import com.lumina.security.core.security.SecurityPolicy
import com.lumina.security.domain.HistoryStock
import com.lumina.security.domain.confirmText

@Composable
fun SettingsScreen(
    historyStock: HistoryStock,
    historyErasePrompt: Boolean,
    historyEraseNote: String?,
    onRequestHistoryErase: () -> Unit,
    onConfirmHistoryErase: () -> Unit,
    onDismissHistoryErase: () -> Unit,
    modifier: Modifier = Modifier,
) {
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(24.dp),
        verticalArrangement = Arrangement.spacedBy(16.dp),
    ) {
        item {
            Section(
                title = "Qué hace",
                body = "Lúmina revisa nueve ajustes del propio teléfono: versión de Android, parche de seguridad, bloqueo de pantalla, opciones de desarrollador, depuración ADB, VPN activa, certificados de usuario, servicios de accesibilidad y la combinación de opciones de desarrollador con depuración inalámbrica.",
            )
        }
        item {
            Section(
                title = "Qué no hace",
                body = ProductLimits.NOT_A_MALWARE_SCAN +
                    " No lee mensajes, cámara, micrófono, contactos ni ubicación. No enumera las aplicaciones instaladas.",
            )
        }
        item {
            Section(
                title = "Privacidad",
                body = "No hay telemetría, publicidad ni rastreadores. El análisis no sale del dispositivo. ${ProductLimits.HISTORY_NOTE} Desde esta pantalla se puede borrar el historial guardado, el archivo activo y los archivados, después de confirmar. La copia de seguridad está desactivada. El único permiso es ACCESS_NETWORK_STATE, normal y concedido al instalar: solo permite ver si la red activa usa transporte VPN. No muestra el tráfico. ${ProductLimits.VPN_ACTIVE_NETWORK_LIMIT}",
            )
        }
        item {
            Section(
                title = "Cómo leer un hallazgo",
                body = "Cada resultado trae severidad, confianza, exposición, evidencia, explicación, corrección y limitaciones. ${ProductLimits.SCORE_NOTE} La suma interna queda en el desglose. Los pesos se revisaron el ${SecurityPolicy.REVIEWED_ON}.",
            )
        }
        if (historyStock.offersErase || historyEraseNote != null) {
            item {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    Text("Historial", style = MaterialTheme.typography.titleMedium)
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
                body = "Código abierto, Apache-2.0. Orientación informativa: no sustituye una revisión profesional del dispositivo.",
            )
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
private fun Section(title: String, body: String) {
    Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
        Text(title, style = MaterialTheme.typography.titleMedium)
        Text(body, style = MaterialTheme.typography.bodyLarge)
    }
}
