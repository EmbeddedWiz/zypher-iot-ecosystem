/**
 * @file DevicePanel.kt
 * @brief Device control frame: common header, status row and panel selection.
 */

package com.embeddedwiz.mcunix.ui.device

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.embeddedwiz.mcunix.Esp32S3Control
import com.embeddedwiz.mcunix.ZypherProtocol

/**
 * @brief Renders the control frame for a connected device.
 *
 * The header and telemetry cards are common to every device type. The
 * control surface below them is picked by the discovery device type and
 * lives in its own file: LED, relay or generic (motor, microphone, unknown).
 */
@Composable
fun DevicePanel(device: Esp32S3Control) {
    // Scrollable so the LIVE STATE strip is reachable on short screens.
    Column(
        modifier = Modifier
            .fillMaxSize()
            .verticalScroll(rememberScrollState())
            .padding(8.dp)
    ) {
        Text(
            text = "${device.name} System Control",
            style = MaterialTheme.typography.headlineSmall,
            color = MaterialTheme.colorScheme.primary,
            fontWeight = FontWeight.SemiBold
        )
        Text(
            text = "TYPE ${device.deviceTypeLabel}" +
                if (device.serviceClass.isNotEmpty()) " · ${device.serviceClass}" else "",
            fontSize = 10.sp,
            color = Color.Gray
        )

        if (device.isSecure) {
            val transport = if (device.linkKind == "BT") "BT" else "TLS"
            Text(
                text = "$transport ${device.negotiatedProtocol} · ${device.cipherSuite} · pin ${if (device.certPinOk) "OK" else "FAILED"}",
                fontSize = 10.sp,
                color = if (device.certPinOk) Color(0xFF4CAF50) else Color(0xFFF44336)
            )
        } else if (device.linkKind == "BT") {
            Text(
                text = "BT PLAIN · no link encryption",
                fontSize = 10.sp,
                color = Color.Gray
            )
        } else if (device.lastError.isNotEmpty()) {
            Text(text = device.lastError, fontSize = 10.sp, color = Color(0xFFF44336))
        }

        Spacer(modifier = Modifier.height(16.dp))

        /** Hardware Status Row (Telemetry visualization) */
        Row(
            modifier = Modifier.fillMaxWidth(),
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            StatusCard(
                Modifier.weight(1f),
                "BOOT BTN",
                if (device.bootButtonPressed) "ACTIVE" else "IDLE",
                if (device.bootButtonPressed) Color.Red else Color.Unspecified
            )
            StatusCard(Modifier.weight(1f), "DIE TEMP", device.coreTemp)
            StatusCard(Modifier.weight(1f), "UPTIME", "${device.uptime}s")
        }

        Spacer(modifier = Modifier.height(24.dp))

        // The discovery device type selects the control surface. Type 0
        // (legacy firmware) means an LED node, so it keeps the LED panel.
        when (device.deviceType) {
            ZypherProtocol.DeviceType.RELAY -> RelayDevicePanel(device)
            ZypherProtocol.DeviceType.MOTOR,
            ZypherProtocol.DeviceType.MICROPHONE -> GenericDevicePanel(device)
            else -> LedDevicePanel(device)
        }
    }
}
