package com.lumina.security.feature.scan

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp

private val checks = listOf(
    "Lectura de notificaciones",
    "Administradores del dispositivo",
    "Versión de Android",
    "Nivel del parche de seguridad",
    "Bloqueo seguro del dispositivo",
    "Opciones de desarrollador",
    "Depuración ADB",
    "VPN activa",
    "Certificados de usuario",
    "VPN con certificado de usuario",
    "Servicios de accesibilidad",
    "Desarrollador y depuración inalámbrica",
)

@Composable
fun ScanScreen(
    phase: ScanPhase,
    errorMessage: String?,
    onRetry: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .padding(24.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        when (phase) {
            ScanPhase.Failed -> {
                Text(
                    text = errorMessage ?: "No se pudo completar la revisión.",
                    style = MaterialTheme.typography.bodyLarge,
                )
                Button(onClick = onRetry) {
                    Text("Reintentar")
                }
            }
            else -> {
                CircularProgressIndicator()
                Text(
                    text = "Leyendo ajustes del sistema",
                    style = MaterialTheme.typography.titleLarge,
                )
                Text(
                    text = "Doce comprobaciones, en el teléfono. Sin red y sin permisos sensibles.",
                    style = MaterialTheme.typography.bodyMedium,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
        Spacer(Modifier.height(8.dp))
        checks.forEach { name ->
            Text(
                text = "· $name",
                style = MaterialTheme.typography.bodyLarge,
            )
        }
    }
}
