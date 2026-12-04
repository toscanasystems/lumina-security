package com.lumina.security.feature.dashboard

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.unit.dp
import com.lumina.security.R
import com.lumina.security.core.security.ProductLimits
import com.lumina.security.ui.ToscanaCredit

@Composable
fun DashboardScreen(
    hasFindings: Boolean,
    onAnalyze: () -> Unit,
    onOpenFindings: () -> Unit,
    onOpenApps: () -> Unit,
    onOpenSettings: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Column(
        modifier = modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(horizontal = 24.dp, vertical = 32.dp),
    ) {
        Spacer(Modifier.height(24.dp))
        Text(
            text = "AUDITORÍA LOCAL",
            style = MaterialTheme.typography.labelLarge,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(8.dp))
        Row(
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp),
        ) {
            Icon(
                painter = painterResource(R.drawable.ic_lumina_mark),
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary,
                modifier = Modifier.size(40.dp),
            )
            Text(
                text = "Lúmina",
                style = MaterialTheme.typography.displayMedium,
            )
        }
        Spacer(Modifier.height(12.dp))
        Text(
            text = "Detecta riesgos. Protege tu privacidad. Recupera el control.",
            style = MaterialTheme.typography.titleMedium,
        )
        Spacer(Modifier.height(28.dp))
        Button(
            onClick = onAnalyze,
            modifier = Modifier.fillMaxWidth(),
        ) {
            Text("Analizar dispositivo")
        }
        if (hasFindings) {
            TextButton(onClick = onOpenFindings) {
                Text("Ver último análisis")
            }
        }
        TextButton(onClick = onOpenApps) {
            Text("Aplicaciones")
        }
        TextButton(onClick = onOpenSettings) {
            Text("Acerca de esta revisión")
        }
        Spacer(Modifier.height(28.dp))
        Text(
            text = ProductLimits.DASHBOARD_NOTE,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        Spacer(Modifier.height(24.dp))
        Text(
            text = ToscanaCredit.FOOTER,
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
    }
}
