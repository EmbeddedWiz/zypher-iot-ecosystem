/**
 * @file LedDevicePanel.kt
 * @brief Control surface for LED controller devices (RGB sliders and preview).
 */

package com.embeddedwiz.mcunix.ui.device

import androidx.compose.foundation.Canvas
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.gestures.awaitEachGesture
import androidx.compose.foundation.gestures.awaitFirstDown
import androidx.compose.foundation.gestures.drag
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.geometry.Offset
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.StrokeCap
import androidx.compose.ui.input.pointer.pointerInput
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.embeddedwiz.mcunix.Esp32S3Control

/**
 * @brief RGB sliders and the live preview (LED controller).
 */
@Composable
fun LedDevicePanel(device: Esp32S3Control) {
    Text(
        "Light Management Interface",
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold
    )
    Spacer(modifier = Modifier.height(8.dp))

    /** 24-bit Color Mapping Sliders */
    ColorSlider("Red Channel", device.r, Color.Red) { device.r = it }
    ColorSlider("Green Channel", device.g, Color.Green) { device.g = it }
    ColorSlider("Blue Channel", device.b, Color.Blue) { device.b = it }

    Spacer(modifier = Modifier.height(12.dp))

    /** Visual Hardware Simulation (Preview) */
    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(
            "LIVE STATE",
            modifier = Modifier.width(70.dp),
            fontSize = 10.sp,
            fontWeight = FontWeight.Bold,
            color = Color.Gray
        )
        Box(
            modifier = Modifier
                .weight(1f)
                .height(44.dp)
                .background(Color(device.r, device.g, device.b), RoundedCornerShape(4.dp))
                .border(1.dp, MaterialTheme.colorScheme.outlineVariant, RoundedCornerShape(4.dp))
        )
    }
}

/**
 * @brief High-precision control slider with channel-specific color feedback.
 *
 * Drawn on a Canvas instead of the M3 Slider: the Material3 slider changed its
 * thumb/track geometry between releases and rendered as stretched pills on this
 * layout. A fixed 4dp track + 18dp thumb looks identical on every row.
 */
@Composable
private fun ColorSlider(
    label: String,
    value: Float,
    color: Color,
    onValueChange: (Float) -> Unit
) {
    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth().padding(vertical = 4.dp)
    ) {
        Text(
            text = label,
            modifier = Modifier.width(85.dp),
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium,
            color = Color.Gray
        )
        Canvas(
            modifier = Modifier
                .weight(1f)
                .height(36.dp)
                .pointerInput(Unit) {
                    awaitEachGesture {
                        // Seek immediately on touch-down, then track the finger.
                        val down = awaitFirstDown()
                        onValueChange((down.position.x / size.width).coerceIn(0f, 1f))
                        drag(down.id) { change ->
                            onValueChange((change.position.x / size.width).coerceIn(0f, 1f))
                        }
                    }
                }
        ) {
            val cy = size.height / 2f
            val stroke = 4.dp.toPx()
            val x = size.width * value.coerceIn(0f, 1f)

            drawLine(
                color = Color.LightGray.copy(alpha = 0.25f),
                start = Offset(0f, cy),
                end = Offset(size.width, cy),
                strokeWidth = stroke,
                cap = StrokeCap.Round
            )
            drawLine(
                color = color.copy(alpha = 0.6f),
                start = Offset(0f, cy),
                end = Offset(x, cy),
                strokeWidth = stroke,
                cap = StrokeCap.Round
            )
            drawCircle(color = color, radius = 9.dp.toPx(), center = Offset(x, cy))
        }
    }
}
