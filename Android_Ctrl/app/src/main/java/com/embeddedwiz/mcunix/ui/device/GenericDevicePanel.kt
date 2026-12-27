/**
 * @file GenericDevicePanel.kt
 * @brief Placeholder panel for device types without a dedicated control surface.
 */

package com.embeddedwiz.mcunix.ui.device

import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.embeddedwiz.mcunix.Esp32S3Control

/**
 * @brief Placeholder for types without a dedicated panel yet.
 *
 * Sessions, telemetry and OTA still work; only the actuator control is
 * missing, so the node is not locked out of firmware updates.
 */
@Composable
fun GenericDevicePanel(device: Esp32S3Control) {
    Text(
        "Control surface",
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold
    )
    Spacer(modifier = Modifier.height(8.dp))
    Text(
        text = "No dedicated panel for ${device.deviceTypeLabel} yet. " +
            "Telemetry, sessions and firmware updates are available.",
        fontSize = 11.sp,
        color = Color.Gray
    )
}
