/**
 * @file TechnicalLogo.kt
 * @brief Procedural vector logo drawn with Canvas.
 */

package com.embeddedwiz.mcunix.ui

import androidx.compose.foundation.Canvas
import androidx.compose.material3.MaterialTheme
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.Path
import androidx.compose.ui.graphics.drawscope.Stroke
import androidx.compose.ui.unit.dp

/**
 * @brief Procedural Vector Logo:
 * Represents an IoT node using gexa-grid geometry.
 * Drawn via Canvas to eliminate raster assets and ensure resolution independence.
 */
@Composable
fun TechnicalLogo(modifier: Modifier = Modifier, color: Color = MaterialTheme.colorScheme.primary) {
    Canvas(modifier = modifier) {
        val w = size.width
        val h = size.height
        val strokeWidth = 3.dp.toPx()

        val hexPath = Path().apply {
            moveTo(w * 0.5f, 0f)
            lineTo(w, h * 0.25f)
            lineTo(w, h * 0.75f)
            lineTo(w * 0.5f, h)
            lineTo(0f, h * 0.75f)
            lineTo(0f, h * 0.25f)
            close()
        }
        drawPath(hexPath, color = color, style = Stroke(width = strokeWidth))
        drawCircle(color = color, radius = w * 0.15f, center = center)

        drawLine(color = color, start = center, end = androidx.compose.ui.geometry.Offset(w * 0.5f, h * 0.15f), strokeWidth = strokeWidth * 0.6f)
        drawLine(color = color, start = center, end = androidx.compose.ui.geometry.Offset(w * 0.15f, h * 0.7f), strokeWidth = strokeWidth * 0.6f)
        drawLine(color = color, start = center, end = androidx.compose.ui.geometry.Offset(w * 0.85f, h * 0.7f), strokeWidth = strokeWidth * 0.6f)

        drawCircle(color = color, radius = w * 0.05f, center = androidx.compose.ui.geometry.Offset(w * 0.5f, h * 0.15f))
        drawCircle(color = color, radius = w * 0.05f, center = androidx.compose.ui.geometry.Offset(w * 0.15f, h * 0.7f))
        drawCircle(color = color, radius = w * 0.05f, center = androidx.compose.ui.geometry.Offset(w * 0.85f, h * 0.7f))
    }
}
