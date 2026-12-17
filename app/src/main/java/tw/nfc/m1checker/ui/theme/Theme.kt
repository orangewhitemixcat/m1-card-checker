package tw.nfc.m1checker.ui.theme

import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.darkColorScheme
import androidx.compose.material3.lightColorScheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.graphics.Color

private val LightColors = lightColorScheme(
    primary = Color(0xFF0F766E),
    onPrimary = Color.White,
    primaryContainer = Color(0xFFCCFBF1),
    onPrimaryContainer = Color(0xFF134E4A),
    secondary = Color(0xFF475569),
    onSecondary = Color.White,
    secondaryContainer = Color(0xFFE2E8F0),
    onSecondaryContainer = Color(0xFF1E293B),
    background = Color(0xFFF8FAFC),
    onBackground = Color(0xFF0F172A),
    surface = Color.White,
    onSurface = Color(0xFF0F172A),
    surfaceVariant = Color(0xFFF1F5F9),
    onSurfaceVariant = Color(0xFF475569),
    outline = Color(0xFFCBD5E1)
)

private val DarkColors = darkColorScheme(
    primary = Color(0xFF2DD4BF),
    onPrimary = Color(0xFF042F2E),
    primaryContainer = Color(0xFF115E59),
    onPrimaryContainer = Color(0xFFCCFBF1),
    secondary = Color(0xFF94A3B8),
    onSecondary = Color(0xFF0F172A),
    secondaryContainer = Color(0xFF334155),
    onSecondaryContainer = Color(0xFFE2E8F0),
    background = Color(0xFF0B1120),
    onBackground = Color(0xFFF1F5F9),
    surface = Color(0xFF111827),
    onSurface = Color(0xFFF1F5F9),
    surfaceVariant = Color(0xFF1E293B),
    onSurfaceVariant = Color(0xFF94A3B8),
    outline = Color(0xFF334155)
)

/** 卡片加密型態專用狀態色（自動適應淺色／深色模式） */
data class StatusPalette(
    val unencryptedFg: Color,
    val unencryptedBg: Color,
    val semiEncryptedFg: Color,
    val semiEncryptedBg: Color,
    val fullEncryptedFg: Color,
    val fullEncryptedBg: Color,
    val neutralFg: Color,
    val neutralBg: Color
)

@Composable
fun rememberStatusPalette(darkTheme: Boolean = isSystemInDarkTheme()): StatusPalette {
    return if (darkTheme) {
        StatusPalette(
            unencryptedFg = Color(0xFF4ADE80),
            unencryptedBg = Color(0xFF14532D),
            semiEncryptedFg = Color(0xFFFBBF24),
            semiEncryptedBg = Color(0xFF78350F),
            fullEncryptedFg = Color(0xFFF87171),
            fullEncryptedBg = Color(0xFF7F1D1D),
            neutralFg = Color(0xFFCBD5E1),
            neutralBg = Color(0xFF1E293B)
        )
    } else {
        StatusPalette(
            unencryptedFg = Color(0xFF15803D),
            unencryptedBg = Color(0xFFDCFCE7),
            semiEncryptedFg = Color(0xFFB45309),
            semiEncryptedBg = Color(0xFFFEF3C7),
            fullEncryptedFg = Color(0xFFB91C1C),
            fullEncryptedBg = Color(0xFFFEE2E2),
            neutralFg = Color(0xFF334155),
            neutralBg = Color(0xFFE2E8F0)
        )
    }
}

@Composable
fun M1CheckerTheme(
    darkTheme: Boolean = isSystemInDarkTheme(),
    content: @Composable () -> Unit
) {
    MaterialTheme(
        colorScheme = if (darkTheme) DarkColors else LightColors,
        content = content
    )
}
