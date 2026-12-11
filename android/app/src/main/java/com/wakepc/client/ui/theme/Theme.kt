package com.wakepc.client.ui.theme

import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

val Accent = Color(0xFF4ADE80)
val AccentInk = Color(0xFF052E14)
val Danger = Color(0xFFF87171)
val Warn = Color(0xFFFBBF24)
val Bg = Color(0xFF0F1216)
val Panel = Color(0xFF171B21)
val Line = Color(0xFF262C35)
val Muted = Color(0xFF8A94A3)

private val scheme = darkColorScheme(
    primary = Accent,
    onPrimary = AccentInk,
    secondary = Accent,
    background = Bg,
    onBackground = Color(0xFFE6E9EE),
    surface = Bg,
    onSurface = Color(0xFFE6E9EE),
    surfaceVariant = Panel,
    onSurfaceVariant = Muted,
    surfaceContainer = Panel,
    surfaceContainerHigh = Panel,
    surfaceContainerHighest = Line,
    outline = Line,
    error = Danger,
)

@Composable
fun WakeTheme(content: @Composable () -> Unit) {
    MaterialTheme(colorScheme = scheme, content = content)
}
