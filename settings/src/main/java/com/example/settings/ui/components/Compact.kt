package com.example.settings.ui.components

import androidx.compose.runtime.Composable
import androidx.compose.runtime.ReadOnlyComposable
import androidx.compose.ui.platform.LocalConfiguration
import androidx.compose.ui.unit.Dp
import androidx.compose.ui.unit.dp

/** Screens narrower than this (a 3" phone such as the Unihertz Jelly Star is ~240dp wide) get the tighter layout. */
internal const val COMPACT_WIDTH_DP = 300

@Composable
@ReadOnlyComposable
internal fun isCompactWidth(): Boolean = LocalConfiguration.current.screenWidthDp < COMPACT_WIDTH_DP

/** Side margin of a whole screen. */
@Composable
@ReadOnlyComposable
internal fun screenPadding(): Dp = if (isCompactWidth()) 6.dp else 12.dp

/** Inner padding of a card / sheet section. */
@Composable
@ReadOnlyComposable
internal fun cardPadding(regular: Dp = 14.dp): Dp = if (isCompactWidth()) minOf(regular, 9.dp) else regular
