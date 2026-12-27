/**
 * @file Table.kt
 * @brief Small table header and cell composables for the device inventory.
 */

package com.embeddedwiz.mcunix.ui

import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.sp

@Composable
fun TableHeader(text: String, width: androidx.compose.ui.unit.Dp) {
    Text(text, modifier = Modifier.width(width), fontWeight = FontWeight.Black, fontSize = 10.sp, color = Color.LightGray, textAlign = TextAlign.Center)
}

@Composable
fun TableCell(text: String, width: androidx.compose.ui.unit.Dp, isSelected: Boolean) {
    Text(text, modifier = Modifier.width(width), fontSize = 11.sp, color = if (isSelected) MaterialTheme.colorScheme.primary else MaterialTheme.colorScheme.onSurface, textAlign = TextAlign.Center, maxLines = 1)
}
