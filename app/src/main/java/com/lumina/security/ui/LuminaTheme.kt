package com.lumina.security.ui

import android.os.Build
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.dynamicDarkColorScheme
import androidx.compose.material3.dynamicLightColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext

private val LightColors = lightColorScheme(
    primary = Color(0xFF0E6B62),
    onPrimary = Color(0xFFFFFFFF),
    secondary = Color(0xFF3D5A4C),
    background = Color(0xFFF4F7F6),
    surface = Color(0xFFF4F7F6),
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF7DDECC),
    onPrimary = Color(0xFF00332E),
    background = Color(0xFF101614),
    surface = Color(0xFF101614),
)

@Composable
fun LuminaTheme(content: @Composable () -> Unit) {
    val context = LocalContext.current
    val dark = isSystemInDarkTheme()
    val colors = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
        if (dark) dynamicDarkColorScheme(context) else dynamicLightColorScheme(context)
    } else if (dark) {
        DarkColors
    } else {
        LightColors
    }
    MaterialTheme(
        colorScheme = colors,
        content = content,
    )
}
