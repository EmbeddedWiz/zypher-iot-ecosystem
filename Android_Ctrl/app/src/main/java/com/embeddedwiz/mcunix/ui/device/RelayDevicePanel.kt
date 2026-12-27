/**
 * @file RelayDevicePanel.kt
 * @brief Control surface for relay devices (single output toggle).
 */

package com.embeddedwiz.mcunix.ui.device

import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.width
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.embeddedwiz.mcunix.Esp32S3Control

/**
 * @brief Single relay toggle for RELAY nodes.
 */
@Composable
fun RelayDevicePanel(device: Esp32S3Control) {
    Text(
        "Relay Control",
        style = MaterialTheme.typography.titleMedium,
        fontWeight = FontWeight.Bold
    )
    Spacer(modifier = Modifier.height(8.dp))

    Row(verticalAlignment = Alignment.CenterVertically) {
        Text(
            text = "RELAY OUTPUT",
            modifier = Modifier.width(110.dp),
            fontSize = 11.sp,
            fontWeight = FontWeight.Medium,
            color = Color.Gray
        )
        Switch(checked = device.relayOn, onCheckedChange = { device.relayOn = it })
        Spacer(modifier = Modifier.width(10.dp))
        Text(
            text = if (device.relayOn) "ON" else "OFF",
            fontSize = 13.sp,
            fontWeight = FontWeight.Bold,
            color = if (device.relayOn) Color(0xFF4CAF50) else Color.Gray
        )
    }

    Spacer(modifier = Modifier.height(8.dp))
    Text(
        text = "The relay follows the CONTROL status bit. RGB fields are ignored on this device.",
        fontSize = 10.sp,
        color = Color.Gray
    )
}
