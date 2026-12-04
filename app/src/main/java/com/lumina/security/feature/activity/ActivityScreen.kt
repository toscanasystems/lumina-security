package com.lumina.security.feature.activity

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Build
import android.provider.Settings
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.PaddingValues
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.unit.dp
import androidx.lifecycle.compose.LifecycleResumeEffect
import com.lumina.security.core.activity.ActivityInsights
import com.lumina.security.core.activity.AppUsage
import com.lumina.security.core.indicators.KnownStalkerware
import com.lumina.security.core.report.ReadableText
import com.lumina.security.feature.scan.ActivityState
import java.text.DateFormat
import java.util.Date

@Composable
fun ActivityScreen(
    state: ActivityState,
    onRefresh: () -> Unit,
    modifier: Modifier = Modifier,
) {
    LifecycleResumeEffect(Unit) {
        onRefresh()
        onPauseOrDispose { }
    }
    LazyColumn(
        modifier = modifier.fillMaxSize(),
        contentPadding = PaddingValues(16.dp),
        verticalArrangement = Arrangement.spacedBy(12.dp),
    ) {
        if (!state.loaded) {
            item { Text("Leyendo la actividad que Android ya registra.") }
            return@LazyColumn
        }
        state.note?.let { item { Text(it) } }
        if (!state.accessGranted) {
            item { AccessCard() }
            return@LazyColumn
        }
        item {
            Text(
                ActivityInsights.LIMITS,
                style = MaterialTheme.typography.bodySmall,
                color = MaterialTheme.colorScheme.onSurfaceVariant,
            )
        }
        val flagged = ActivityInsights.stalkerwareHits(state.rows)
        if (flagged.isNotEmpty()) {
            item { Text("Coincidencias con la lista de stalkerware", style = MaterialTheme.typography.titleMedium) }
            items(flagged, key = { "stalk-${it.first.packageName}" }) { (app, matches) ->
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text(app.label, style = MaterialTheme.typography.titleMedium)
                        Text(ReadableText.withPackageBreaks(app.packageName), style = MaterialTheme.typography.bodySmall)
                        matches.forEach { Text("${it.family}: coincide por ${it.via.label}.") }
                        Text(KnownStalkerware.MATCH_NOTE)
                    }
                }
            }
        }
        val users = ActivityInsights.userApps(state.rows)
        item { Text("Aplicaciones de usuario, últimos ${ActivityInsights.PERIOD_DAYS} días", style = MaterialTheme.typography.titleMedium) }
        if (users.isEmpty()) {
            item { Text("No hay actividad registrada de aplicaciones de usuario en este periodo.") }
        }
        items(users, key = { "user-${it.packageName}" }) { UsageCard(it) }
        val unseen = ActivityInsights.unseen(state.rows)
        if (unseen.isNotEmpty()) {
            item { Text("Actividad de paquetes que Lúmina no ve", style = MaterialTheme.typography.titleMedium) }
            item { Text(ActivityInsights.HIDDEN_NOTE, style = MaterialTheme.typography.bodySmall) }
            items(unseen, key = { "unseen-${it.packageName}" }) { UsageCard(it) }
        }
    }
}

@Composable
private fun AccessCard() {
    val context = LocalContext.current
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
            Text("Hace falta el acceso de uso", style = MaterialTheme.typography.titleMedium)
            Text(
                "Para mostrar el tiempo en primer plano y los datos de cada aplicación, Android pide un acceso especial. " +
                    "Lo concedes tú en Ajustes y lo puedes quitar cuando quieras. Lúmina funciona sin él.",
            )
            Text(ActivityInsights.LIMITS, style = MaterialTheme.typography.bodySmall)
            Button(onClick = {
                val intent = Intent(Settings.ACTION_USAGE_ACCESS_SETTINGS).apply {
                    if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) data = Uri.parse("package:${context.packageName}")
                    addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
                }
                try {
                    context.startActivity(intent)
                } catch (_: ActivityNotFoundException) {
                    // La tarjeta sigue en pantalla si el sistema no abre esa pantalla.
                }
            }) { Text("Abrir el acceso de uso") }
        }
    }
}

@Composable
private fun UsageCard(app: AppUsage) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
            Text(app.label, style = MaterialTheme.typography.titleMedium)
            if (app.label != app.packageName) {
                Text(ReadableText.withPackageBreaks(app.packageName), style = MaterialTheme.typography.bodySmall)
            }
            Text("Primer plano: ${ActivityInsights.duration(app.foregroundMillis)}${lastUsed(app)}")
            Text(dataLine(app))
            if (ActivityInsights.dataWithoutForeground(app)) {
                Text(
                    "Usó datos sin estar en primer plano. Es habitual en sincronizaciones; no confirma nada.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant,
                )
            }
        }
    }
}

private fun lastUsed(app: AppUsage): String =
    if (app.lastUsedEpochMillis <= 0L) {
        ""
    } else {
        " · Última vez: ${DateFormat.getDateInstance(DateFormat.MEDIUM).format(Date(app.lastUsedEpochMillis))}"
    }

private fun dataLine(app: AppUsage): String {
    if (app.mobileBytes == null && app.wifiBytes == null) return "Datos: el sistema no los dejó leer."
    val mobile = app.mobileBytes?.let { ActivityInsights.bytes(it) } ?: "sin lectura"
    val wifi = app.wifiBytes?.let { ActivityInsights.bytes(it) } ?: "sin lectura"
    return "Datos móviles: $mobile · Wi-Fi: $wifi"
}
