/**
 * @file SettingsScreen.kt
 * @brief Transport selection, appearance and firmware update settings.
 */

package com.embeddedwiz.mcunix.ui

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.ArrowBack
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.embeddedwiz.mcunix.Esp32S3Control
import com.embeddedwiz.mcunix.SmartDeviceControl
import com.embeddedwiz.mcunix.ota.PcFirmwareInfo
import com.embeddedwiz.mcunix.transport.TransportMode

/**
 * @brief System settings: transport selection, appearance, and firmware update.
 * Moved out of the inventory screen so the device list gets the full height.
 */
@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    devices: List<SmartDeviceControl>,
    transportMode: TransportMode,
    isDarkMode: Boolean,
    onThemeToggle: () -> Unit,
    onTransportChange: (TransportMode) -> Unit,
    onOtaClick: () -> Unit,
    pcHost: String,
    onPcHostChange: (String) -> Unit,
    firmwareList: List<PcFirmwareInfo>,
    firmwareStatus: String,
    firmwareBusy: Boolean,
    onPcListLoad: () -> Unit,
    onPcImageClick: (PcFirmwareInfo) -> Unit,
    onBack: () -> Unit
) {
    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Settings", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.Default.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(innerPadding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState())
        ) {
            Text(
                text = "TRANSPORT",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = Color.Gray
            )
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { onTransportChange(TransportMode.PLAIN_UDP) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(4.dp),
                    colors = if (transportMode == TransportMode.PLAIN_UDP) {
                        ButtonDefaults.outlinedButtonColors(
                            containerColor = MaterialTheme.colorScheme.primaryContainer
                        )
                    } else {
                        ButtonDefaults.outlinedButtonColors()
                    }
                ) {
                    Text(TransportMode.PLAIN_UDP.label, fontSize = 11.sp)
                }
                OutlinedButton(
                    onClick = { onTransportChange(TransportMode.TLS_TCP) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(4.dp),
                    colors = if (transportMode == TransportMode.TLS_TCP) {
                        ButtonDefaults.outlinedButtonColors(
                            containerColor = MaterialTheme.colorScheme.primaryContainer
                        )
                    } else {
                        ButtonDefaults.outlinedButtonColors()
                    }
                ) {
                    Text(TransportMode.TLS_TCP.label, fontSize = 11.sp)
                }
            }
            Spacer(modifier = Modifier.height(8.dp))
            Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                OutlinedButton(
                    onClick = { onTransportChange(TransportMode.BT_PLAIN) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(4.dp),
                    colors = if (transportMode == TransportMode.BT_PLAIN) {
                        ButtonDefaults.outlinedButtonColors(
                            containerColor = MaterialTheme.colorScheme.primaryContainer
                        )
                    } else {
                        ButtonDefaults.outlinedButtonColors()
                    }
                ) {
                    Text(TransportMode.BT_PLAIN.label, fontSize = 11.sp)
                }
                OutlinedButton(
                    onClick = { onTransportChange(TransportMode.BT_SECURE) },
                    modifier = Modifier.weight(1f),
                    shape = RoundedCornerShape(4.dp),
                    colors = if (transportMode == TransportMode.BT_SECURE) {
                        ButtonDefaults.outlinedButtonColors(
                            containerColor = MaterialTheme.colorScheme.primaryContainer
                        )
                    } else {
                        ButtonDefaults.outlinedButtonColors()
                    }
                ) {
                    Text(TransportMode.BT_SECURE.label, fontSize = 11.sp)
                }
            }
            Text(
                text = "BLE modes need Bluetooth permissions. BT SECURE asks for pairing " +
                    "once; OTA works over Wi-Fi only.",
                fontSize = 10.sp,
                color = Color.Gray,
                modifier = Modifier.padding(top = 6.dp)
            )

            HorizontalDivider(modifier = Modifier.padding(vertical = 16.dp))

            Text(
                text = "APPEARANCE",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = Color.Gray
            )
            Row(
                verticalAlignment = Alignment.CenterVertically,
                modifier = Modifier.fillMaxWidth().padding(top = 8.dp)
            ) {
                Text("Dark theme", fontSize = 13.sp)
                Spacer(modifier = Modifier.weight(1f))
                Switch(checked = isDarkMode, onCheckedChange = { onThemeToggle() })
            }

            HorizontalDivider(modifier = Modifier.padding(vertical = 16.dp))

            Text(
                text = "FIRMWARE",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = Color.Gray
            )
            Spacer(modifier = Modifier.height(8.dp))

            // PC helper (tools/tls/serve_firmware.py): the phone asks for the
            // list of signed images, you pick one, and the app downloads it.
            // No ESP connection is needed for this step.
            OutlinedTextField(
                value = pcHost,
                onValueChange = onPcHostChange,
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = {
                    Text("PC server IP or name (e.g. 192.168.1.50, pc.local)", fontSize = 11.sp)
                }
            )
            Text(
                text = "Saved automatically. The phone downloads and verifies the signed " +
                    "image, then keeps it in Downloads/Zypher.",
                fontSize = 10.sp,
                color = Color.Gray,
                modifier = Modifier.padding(top = 4.dp)
            )
            Spacer(modifier = Modifier.height(8.dp))
            OutlinedButton(
                onClick = onPcListLoad,
                enabled = !firmwareBusy,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("REFRESH FIRMWARE LIST", fontSize = 11.sp)
            }
            if (firmwareStatus.isNotEmpty()) {
                Text(
                    text = firmwareStatus,
                    fontSize = 11.sp,
                    color = MaterialTheme.colorScheme.primary,
                    modifier = Modifier.padding(top = 6.dp)
                )
            }
            if (firmwareList.isEmpty() && firmwareStatus.isEmpty()) {
                Text(
                    text = "No list loaded yet. Enter the PC address and tap REFRESH.",
                    fontSize = 10.sp,
                    color = Color.Gray,
                    modifier = Modifier.padding(top = 6.dp)
                )
            }

            val espDevices = devices.filterIsInstance<Esp32S3Control>()
            val connectedFw = espDevices
                .firstOrNull { it.isConnected && it.isSecure && it.linkKind != "BT" }
                ?.firmwareVersion
            val otaBusy = firmwareBusy || espDevices.any {
                it.otaState.startsWith("uploading") ||
                    it.otaState.startsWith("queued") ||
                    it.isConnecting
            }

            firmwareList.forEach { info ->
                val tag = when {
                    connectedFw != null && info.version == connectedFw -> " · current"
                    connectedFw != null && info.version < connectedFw -> " · rollback"
                    else -> ""
                }
                Spacer(modifier = Modifier.height(6.dp))
                OutlinedButton(
                    onClick = { onPcImageClick(info) },
                    enabled = !otaBusy &&
                        !(connectedFw != null && info.version == connectedFw),
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(4.dp)
                ) {
                    Text(
                        "v${info.versionString} · ${info.size / 1024} KB · ${info.date}$tag",
                        fontSize = 10.sp
                    )
                }
            }
            if (firmwareList.isNotEmpty()) {
                Text(
                    text = "Tap an image to download it. If one ESP32 is on Wi-Fi, the app " +
                        "connects over TLS and installs it automatically; otherwise the " +
                        "file is saved for later.",
                    fontSize = 10.sp,
                    color = Color.Gray,
                    modifier = Modifier.padding(top = 6.dp)
                )
            }

            val visibleDevices = espDevices.filter { it.wifiOnline || it.isConnected }
            if (visibleDevices.isNotEmpty()) {
                Spacer(modifier = Modifier.height(12.dp))
                visibleDevices.forEach { dev ->
                    Text(
                        text = "${dev.name} · FW ${dev.firmwareVersionString}" +
                            (if (dev.otaState.isNotEmpty()) " · ${dev.otaState}" else ""),
                        fontSize = 11.sp,
                        color = Color.Gray
                    )
                }
            }

            Spacer(modifier = Modifier.height(12.dp))
            OutlinedButton(
                onClick = onOtaClick,
                enabled = !otaBusy,
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(4.dp)
            ) {
                Text("INSTALL FROM PHONE FILES", fontSize = 11.sp)
            }
            Text(
                text = "Advanced: pick zypher-fw-*.bin and its .ota.json from Downloads/Zypher.",
                fontSize = 10.sp,
                color = Color.Gray,
                modifier = Modifier.padding(top = 4.dp)
            )
        }
    }
}
