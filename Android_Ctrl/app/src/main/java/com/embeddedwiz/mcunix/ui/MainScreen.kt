/**
 * @file MainScreen.kt
 * @brief Device inventory screen with one row per transport interface.
 */

package com.embeddedwiz.mcunix.ui

import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.horizontalScroll
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.CheckCircle
import androidx.compose.material.icons.filled.Info
import androidx.compose.material.icons.filled.Refresh
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import com.embeddedwiz.mcunix.DeviceRow
import com.embeddedwiz.mcunix.Esp32S3Control
import com.embeddedwiz.mcunix.InventoryLink
import com.embeddedwiz.mcunix.SmartDeviceControl
import com.embeddedwiz.mcunix.deviceRowKey
import com.embeddedwiz.mcunix.transport.TransportMode
import com.embeddedwiz.mcunix.useTlsForIp

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun MainScreen(
    devices: List<SmartDeviceControl>,
    transportMode: TransportMode,
    onSettingsClick: () -> Unit,
    onConnectClick: (DeviceRow) -> Unit,
    onDisconnectClick: (DeviceRow) -> Unit
) {
    var selectedId by remember { mutableStateOf<String?>(null) }

    // One row per transport interface with the same serial. IP goes first
    // (Wi-Fi adapter / IP transport), then BT (BLE adapter / BT transport).
    val rows = devices.flatMap { dev ->
        val esp = dev as? Esp32S3Control
        if (esp == null) {
            listOf(DeviceRow(deviceRowKey(dev.id, InventoryLink.IP), dev, InventoryLink.IP))
        } else {
            buildList {
                if (esp.hasWifiInterface) {
                    add(DeviceRow(deviceRowKey(esp.id, InventoryLink.IP), esp, InventoryLink.IP))
                }
                if (esp.hasBleInterface) {
                    add(DeviceRow(deviceRowKey(esp.id, InventoryLink.BT), esp, InventoryLink.BT))
                }
            }
        }
    }
    val selectedRow = rows.find { it.key == selectedId }
    val selectedDevice = selectedRow?.device as? Esp32S3Control
    val selectedLink = selectedRow?.link
    val selectedConnected = selectedDevice != null && selectedLink != null &&
        selectedDevice.isConnected && selectedDevice.activeInterface == selectedLink.id
    val selectedConnecting = selectedDevice != null && selectedDevice.isConnecting &&
        selectedDevice.activeInterface == selectedLink?.id
    val inUseOver = if (selectedDevice != null && selectedDevice.isConnected &&
        selectedLink != null && selectedDevice.activeInterface != selectedLink.id
    ) {
        selectedDevice.activeInterface
    } else {
        ""
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Zypher Device Inventory", fontWeight = FontWeight.Bold) },
                actions = {
                    IconButton(onClick = onSettingsClick) {
                        Icon(
                            imageVector = Icons.Default.Settings,
                            contentDescription = "Settings"
                        )
                    }
                }
            )
        }
    ) { innerPadding ->
        Column(
            modifier = Modifier.fillMaxSize().padding(innerPadding)
                .padding(start = 16.dp, end = 16.dp, top = 4.dp, bottom = 8.dp)
        ) {
            Text(
                text = "HARDWARE REGISTRY",
                style = MaterialTheme.typography.labelMedium,
                fontWeight = FontWeight.Bold,
                color = Color.Gray
            )
            Spacer(modifier = Modifier.height(8.dp))

            // Fixed space for the header and about five rows. When more
            // devices are found, the list scrolls inside the box.
            Box(
                modifier = Modifier.height(220.dp).fillMaxWidth()
                    .border(1.dp, Color.DarkGray, RoundedCornerShape(4.dp))
                    .clip(RoundedCornerShape(4.dp))
            ) {
                val scrollState = rememberScrollState()
                Column(modifier = Modifier.horizontalScroll(scrollState)) {
                    Row(modifier = Modifier.background(Color(0xFF222222)).padding(vertical = 12.dp)) {
                        TableHeader("*", 35.dp)
                        TableHeader("IDENTIFIER", 100.dp)
                        TableHeader("CLASS", 120.dp)
                        TableHeader("UID/SERIAL", 110.dp)
                        TableHeader("TRANSPORT", 75.dp)
                        TableHeader("ADAPTER", 70.dp)
                        TableHeader("ADDRESS", 140.dp)
                        TableHeader("SECURE", 85.dp)
                        TableHeader("LATENCY", 65.dp)
                        TableHeader("FW", 70.dp)
                        TableHeader("PHYSICAL MAC", 140.dp)
                    }
                    HorizontalDivider(color = Color.DarkGray)

                    LazyColumn(modifier = Modifier.fillMaxSize()) {
                        items(rows, key = { it.key }) { row ->
                            val dev = row.device
                            val esp = dev as? Esp32S3Control
                            val isSelected = selectedId == row.key
                            val connectedHere = esp != null && esp.isConnected &&
                                esp.activeInterface == row.link.id
                            val onlineHere = when (row.link) {
                                InventoryLink.IP -> esp?.wifiOnline == true
                                InventoryLink.BT -> esp?.bleOnline == true
                            }
                            Row(
                                modifier = Modifier.clickable { selectedId = row.key }
                                    .background(if (isSelected) MaterialTheme.colorScheme.primaryContainer.copy(alpha = 0.3f) else Color.Transparent)
                                    .padding(vertical = 8.dp),
                                verticalAlignment = Alignment.CenterVertically
                            ) {
                                Box(modifier = Modifier.width(35.dp), contentAlignment = Alignment.Center) {
                                    val icon = when {
                                        connectedHere -> Icons.Default.CheckCircle
                                        onlineHere -> Icons.Default.Refresh
                                        else -> Icons.Default.Info
                                    }
                                    val color = when {
                                        connectedHere -> Color(0xFF4CAF50)
                                        onlineHere -> Color(0xFFFFA000)
                                        else -> Color(0xFFF44336)
                                    }
                                    Icon(icon, null, Modifier.size(16.dp), tint = color)
                                }
                                TableCell(dev.name, 100.dp, isSelected)
                                val classLabel = esp
                                    ?.serviceClass?.takeIf { it.isNotEmpty() }
                                    ?: dev.deviceClass
                                TableCell(classLabel, 120.dp, isSelected)
                                TableCell(dev.id, 110.dp, isSelected)
                                TableCell(row.link.transportLabel, 75.dp, isSelected)
                                TableCell(row.link.adapterLabel, 70.dp, isSelected)
                                val addressLabel = when (row.link) {
                                    InventoryLink.IP -> esp?.ipAddress ?: dev.ipAddress
                                    InventoryLink.BT -> esp?.bleAddress ?: ""
                                }
                                TableCell(addressLabel, 140.dp, isSelected)
                                val secureLabel = when (row.link) {
                                    InventoryLink.IP -> when {
                                        connectedHere && esp?.isSecure == true ->
                                            esp.negotiatedProtocol.ifEmpty { "TLS" }
                                        connectedHere -> "UDP"
                                        useTlsForIp(esp, transportMode) -> "TLS"
                                        else -> "UDP"
                                    }
                                    InventoryLink.BT -> when {
                                        connectedHere && esp?.isSecure == true -> "BT SECURE"
                                        connectedHere -> "BT PLAIN"
                                        transportMode == TransportMode.BT_SECURE -> "BT SECURE"
                                        else -> "BT PLAIN"
                                    }
                                }
                                TableCell(secureLabel, 85.dp, isSelected)
                                val latencyMs = when (row.link) {
                                    InventoryLink.IP -> esp?.ipLatencyMs ?: -1L
                                    InventoryLink.BT -> esp?.btLatencyMs ?: -1L
                                }
                                TableCell(
                                    if (latencyMs >= 0L) "$latencyMs ms" else "—",
                                    65.dp,
                                    isSelected
                                )
                                val fwLabel = esp
                                    ?.takeIf { it.firmwareVersion != 0 }
                                    ?.let { "v${it.firmwareVersionString}" } ?: "—"
                                TableCell(fwLabel, 70.dp, isSelected)
                                val macLabel = when (row.link) {
                                    InventoryLink.IP -> esp?.wifiMac ?: dev.macAddress
                                    InventoryLink.BT -> esp?.bleMac ?: ""
                                }
                                TableCell(macLabel, 140.dp, isSelected)
                            }
                            HorizontalDivider(color = Color.Gray.copy(alpha = 0.2f))
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(8.dp))

            Button(
                onClick = {
                    selectedRow?.let {
                        if (selectedConnected) onDisconnectClick(it) else onConnectClick(it)
                    }
                },
                enabled = selectedRow != null && selectedDevice?.isConnecting != true &&
                    inUseOver.isEmpty(),
                modifier = Modifier.fillMaxWidth(),
                shape = RoundedCornerShape(4.dp)
            ) {
                val label = when {
                    selectedConnecting -> "CONNECTING ..."
                    inUseOver.isNotEmpty() -> "IN USE OVER $inUseOver"
                    selectedConnected -> "RELEASE LOCK"
                    else -> "ACQUIRE CONTROL"
                }
                Text(label, fontWeight = FontWeight.Bold)
            }

            Spacer(modifier = Modifier.height(8.dp))

            Box(modifier = Modifier.weight(1f)) {
                val connectedDevice = if (selectedConnected) selectedDevice else null
                if (connectedDevice != null) {
                    connectedDevice.ControlPanel()
                } else {
                    Box(
                        Modifier.fillMaxSize().padding(top = 16.dp),
                        contentAlignment = Alignment.TopCenter
                    ) {
                        Text(
                            text = "AWAITING AUTHORIZATION",
                            style = MaterialTheme.typography.labelSmall,
                            color = Color.Gray
                        )
                    }
                }
            }
        }
    }
}
