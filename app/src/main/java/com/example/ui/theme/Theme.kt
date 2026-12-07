package com.example.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val DarkColorScheme = darkColorScheme(
    primary = CyberTeal,
    onPrimary = Color(0xFF00241E),
    primaryContainer = CyberTealContainer,
    onPrimaryContainer = CyberTeal,
    secondary = SkyBlueAccent,
    onSecondary = Color(0xFF002133),
    secondaryContainer = NavySurfaceHigh,
    onSecondaryContainer = TextPrimaryDark,
    tertiary = AmberFilter,
    onTertiary = Color(0xFF291800),
    tertiaryContainer = AmberContainer,
    onTertiaryContainer = AmberFilter,
    error = CoralBlock,
    onError = Color(0xFF330006),
    errorContainer = CoralContainer,
    onErrorContainer = CoralBlock,
    background = DeepNavyBg,
    onBackground = TextPrimaryDark,
    surface = NavySurface,
    onSurface = TextPrimaryDark,
    surfaceVariant = NavySurfaceElevated,
    onSurfaceVariant = TextSecondaryDark,
    outline = OutlineDark
)

private val LightColorScheme = lightColorScheme(
    primary = TealLightPrimary,
    onPrimary = Color.White,
    primaryContainer = TealLightContainer,
    onPrimaryContainer = Color(0xFF003630),
    secondary = Color(0xFF0277BD),
    onSecondary = Color.White,
    secondaryContainer = LightSurfaceVariant,
    onSecondaryContainer = TextPrimaryLight,
    tertiary = Color(0xFFD97706),
    onTertiary = Color.White,
    tertiaryContainer = Color(0xFFFEF3C7),
    onTertiaryContainer = Color(0xFF78350F),
    error = Color(0xFFD32F2F),
    onError = Color.White,
    errorContainer = Color(0xFFFFEBEE),
    onErrorContainer = Color(0xFF8E0000),
    background = LightBg,
    onBackground = TextPrimaryLight,
    surface = LightSurface,
    onSurface = TextPrimaryLight,
    surfaceVariant = LightSurfaceVariant,
    onSurfaceVariant = TextSecondaryLight,
    outline = OutlineLight
)

@Composable
fun NetWallTheme(
    darkTheme: Boolean = true, // Cyber Shield dark default for OLED/compact battery efficiency
    content: @Composable () -> Unit
) {
    val colorScheme = if (darkTheme) DarkColorScheme else LightColorScheme
    MaterialTheme(
        colorScheme = colorScheme,
        typography = Typography,
        content = content
    )
}
