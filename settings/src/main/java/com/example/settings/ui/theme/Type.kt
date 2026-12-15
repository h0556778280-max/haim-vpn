package com.example.settings.ui.theme

import androidx.compose.material3.Typography
import androidx.compose.ui.text.TextStyle
import androidx.compose.ui.text.font.Font
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.TextUnit
import androidx.compose.ui.unit.sp
import com.example.settings.R

val HeeboFontFamily = FontFamily(Font(R.font.heebo, FontWeight.Normal))

val JetBrainsMonoFontFamily = FontFamily(Font(R.font.jetbrains_mono, FontWeight.Normal))

private fun text(
    weight: FontWeight,
    size: TextUnit,
    lineHeight: TextUnit,
    family: FontFamily = HeeboFontFamily
) = TextStyle(fontFamily = family, fontWeight = weight, fontSize = size, lineHeight = lineHeight)

val Typography = Typography(
    headlineSmall = text(FontWeight.Bold, 20.sp, 26.sp),
    titleLarge = text(FontWeight.Bold, 18.sp, 24.sp),
    titleMedium = text(FontWeight.SemiBold, 15.sp, 21.sp),
    bodyLarge = text(FontWeight.Normal, 14.sp, 20.sp),
    bodyMedium = text(FontWeight.Normal, 13.sp, 18.sp),
    bodySmall = text(FontWeight.Normal, 11.5.sp, 16.sp),
    labelMedium = text(FontWeight.Medium, 12.sp, 16.sp),
    labelSmall = text(FontWeight.Medium, 10.5.sp, 14.sp, JetBrainsMonoFontFamily)
)
