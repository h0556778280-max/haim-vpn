package com.example

import androidx.compose.runtime.Composable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.ui.platform.LocalConfiguration

/** A small phone (a 3" screen such as the Unihertz Jelly Star is ~240 x 430 dp) gets the tighter layout. */
@Composable
@ReadOnlyComposable
internal fun isCompactScreen(): Boolean {
    val c = LocalConfiguration.current
    return c.screenWidthDp < 300 || c.screenHeightDp < 500
}
