package com.lumina.security.feature.findings

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.unit.dp
import com.lumina.security.core.model.Finding
import com.lumina.security.core.model.readingCoverage
import com.lumina.security.core.security.RiskScore
import com.lumina.security.core.security.ScoreBand
import com.lumina.security.core.security.ScorePolicy
import com.lumina.security.core.security.label

@Composable
fun ScoreRing(score: RiskScore, modifier: Modifier = Modifier) {
    val band = ScorePolicy.scoreBand(score.score)
    val spoken = "${score.shownLabel()}, ${band.label()}"
    val fraction = (score.score.coerceAtLeast(0).toFloat() / ScorePolicy.MAX_SCORE).coerceIn(0f, 1f)
    val color = bandColor(band)
    Box(
        modifier = modifier
            .size(148.dp)
            .semantics { contentDescription = spoken },
        contentAlignment = Alignment.Center,
    ) {
        Canvas(Modifier.size(148.dp)) {
            val stroke = Stroke(width = 14.dp.toPx(), cap = StrokeCap.Round)
            drawArc(
                color = color.copy(alpha = 0.22f),
                startAngle = -90f,
                sweepAngle = 360f,
                useCenter = false,
                style = stroke,
            )
            drawArc(
                color = color,
                startAngle = -90f,
                sweepAngle = 360f * fraction,
                useCenter = false,
                style = stroke,
            )
        }
        Column(horizontalAlignment = Alignment.CenterHorizontally) {
            Text(score.shownLabel(), style = MaterialTheme.typography.titleLarge, color = color)
            Text(band.label(), style = MaterialTheme.typography.labelLarge)
        }
    }
}

@Composable
fun ContributionBar(
    score: RiskScore,
    titles: Map<String, String>,
    modifier: Modifier = Modifier,
) {
    val parts = score.contributions.filter { it.points > 0 }.sortedByDescending { it.points }
    Column(
        modifier = modifier.fillMaxWidth(),
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text("Aportes", style = MaterialTheme.typography.titleMedium)
        Text(
            text = "Cada tramo es el aporte interno de un hallazgo, del mayor al menor. ${score.internalSumLabel()}",
            style = MaterialTheme.typography.bodySmall,
            color = MaterialTheme.colorScheme.onSurfaceVariant,
        )
        if (parts.isEmpty()) {
            Text("Ningún hallazgo aportó puntos.")
            return
        }
        val total = parts.sumOf { it.points }.coerceAtLeast(1)
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .height(28.dp)
                .semantics {
                    contentDescription = parts.joinToString { part ->
                        "${titles[part.findingId] ?: part.findingId} ${part.points}"
                    }
                },
            horizontalArrangement = Arrangement.spacedBy(2.dp),
        ) {
            parts.forEachIndexed { index, part ->
                val color = sliceColor(index)
                Canvas(
                    Modifier
                        .weight(part.points.toFloat() / total)
                        .height(28.dp),
                ) {
                    drawRect(color)
                }
            }
        }
        parts.forEachIndexed { index, part ->
            Text(
                text = "${titles[part.findingId] ?: part.findingId}: ${part.points}",
                color = sliceColor(index),
                style = MaterialTheme.typography.bodyMedium,
            )
        }
    }
}

@Composable
fun CoverageStrip(findings: List<Finding>, modifier: Modifier = Modifier) {
    val coverage = findings.readingCoverage()
    val summary = "${coverage.ok} en orden, ${coverage.attention} piden atención, " +
        "${coverage.unread} no se pudieron leer."
    Column(
        modifier = modifier
            .fillMaxWidth()
            .semantics { contentDescription = summary },
        verticalArrangement = Arrangement.spacedBy(6.dp),
    ) {
        Text("Cobertura de las comprobaciones", style = MaterialTheme.typography.titleMedium)
        Text(summary, style = MaterialTheme.typography.bodyMedium)
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp),
        ) {
            CoverageCell("En orden", coverage.ok, MaterialTheme.colorScheme.primary, Modifier.weight(1f))
            CoverageCell("Atención", coverage.attention, MaterialTheme.colorScheme.secondary, Modifier.weight(1f))
            CoverageCell("No leídas", coverage.unread, MaterialTheme.colorScheme.tertiary, Modifier.weight(1f))
        }
    }
}

@Composable
private fun CoverageCell(label: String, count: Int, color: Color, modifier: Modifier) {
    Column(
        modifier = modifier.padding(vertical = 4.dp),
        horizontalAlignment = Alignment.CenterHorizontally,
    ) {
        Text(count.toString(), style = MaterialTheme.typography.titleLarge, color = color)
        Text(label, style = MaterialTheme.typography.labelMedium)
    }
}

@Composable
private fun bandColor(band: ScoreBand): Color = when (band) {
    ScoreBand.LOW -> MaterialTheme.colorScheme.primary
    ScoreBand.MIDDLE -> MaterialTheme.colorScheme.secondary
    ScoreBand.HIGH -> MaterialTheme.colorScheme.tertiary
}

@Composable
private fun sliceColor(index: Int): Color = when (index % 3) {
    0 -> MaterialTheme.colorScheme.primary
    1 -> MaterialTheme.colorScheme.secondary
    else -> MaterialTheme.colorScheme.tertiary
}
