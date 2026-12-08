package com.securevault.app.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val VaultDarkColors = darkColorScheme(
    primary = Color(0xFF4FD8B0),
    onPrimary = Color(0xFF00382B),
    primaryContainer = Color(0xFF005140),
    onPrimaryContainer = Color(0xFF7BF5CE),
    secondary = Color(0xFFB1CCC2),
    onSecondary = Color(0xFF1D352E),
    background = Color(0xFF0E1513),
    onBackground = Color(0xFFE0E4E1),
    surface = Color(0xFF141C1A),
    onSurface = Color(0xFFE0E4E1),
    surfaceVariant = Color(0xFF212B28),
    onSurfaceVariant = Color(0xFFBACAC4),
    error = Color(0xFFFFB4AB),
    onError = Color(0xFF690005),
    errorContainer = Color(0xFF93000A),
    onErrorContainer = Color(0xFFFFDAD6)
)

private val VaultLightColors = lightColorScheme(
    primary = Color(0xFF006B55),
    onPrimary = Color(0xFFFFFFFF),
    primaryContainer = Color(0xFF7BF5CE),
    onPrimaryContainer = Color(0xFF002018),
    secondary = Color(0xFF4A635B),
    onSecondary = Color(0xFFFFFFFF),
    background = Color(0xFFF6FAF8),
    onBackground = Color(0xFF171D1B),
    surface = Color(0xFFFFFFFF),
    onSurface = Color(0xFF171D1B),
    surfaceVariant = Color(0xFFDBE5E0),
    onSurfaceVariant = Color(0xFF3F4945),
    error = Color(0xFFBA1A1A),
    onError = Color(0xFFFFFFFF),
    errorContainer = Color(0xFFFFDAD6),
    onErrorContainer = Color(0xFF410002)
)

@Composable
fun SecureVaultTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) VaultDarkColors else VaultLightColors,
        content = content
    )
}
