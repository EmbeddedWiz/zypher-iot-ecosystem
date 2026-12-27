/**
 * @file MainActivity.kt
 * @brief Zypher Master Node: window, permissions and Compose host.
 *
 * The activity owns only the Android lifecycle and the UI tree. Inventory,
 * transport selection, firmware helper state and network sessions live in
 * MainViewModel, NetworkEngine, SessionManager and BleInventoryScanner.
 */

package com.embeddedwiz.mcunix

import android.Manifest
import android.os.Bundle
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.foundation.isSystemInDarkTheme
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Surface
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Modifier
import com.embeddedwiz.mcunix.ui.MainScreen
import com.embeddedwiz.mcunix.ui.OpenFirmwareDocuments
import com.embeddedwiz.mcunix.ui.SettingsScreen
import com.embeddedwiz.mcunix.ui.SplashScreen
import com.embeddedwiz.mcunix.ui.theme.ESP32_CtrlTheme

class MainActivity : ComponentActivity() {

    private val viewModel: MainViewModel by viewModels()

    private val blePermissionLauncher = registerForActivityResult(
        ActivityResultContracts.RequestMultiplePermissions()
    ) { results ->
        viewModel.onBlePermissionResult(results)
    }

    private fun isCloneUser(): Boolean = android.os.Process.myUid() / 100000 != 0

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        /**
         * CLONE GUARD:
         * Samsung Dual App / Dual Messenger can place a copy of any
         * package in a secondary user (DUAL_APP = user 95). Besides the
         * duplicate launcher icon, a clone is a separate instance with
         * its own state and can confuse the single-master model. The
         * owner account is user 0, so a different user id means that we
         * are the copy: do not start.
         *
         * Remove the existing copy in Settings (Dual Messenger) or run
         * `adb shell pm uninstall --user 95 com.EmbeddedWiz.mcUnix`.
         */
        if (isCloneUser()) {
            Log.w(AppConfig.LOG_TAG, "Refusing to run as an app clone (secondary user)")
            android.widget.Toast.makeText(
                this, "App clones are not supported", android.widget.Toast.LENGTH_LONG
            ).show()
            finish()
            return
        }

        /**
         * API 33+ hides notifications unless POST_NOTIFICATIONS is granted.
         * The control foreground service still runs without it, but its
         * ongoing notification would be invisible — ask once at startup.
         */
        if (android.os.Build.VERSION.SDK_INT >= android.os.Build.VERSION_CODES.TIRAMISU &&
            checkSelfPermission(android.Manifest.permission.POST_NOTIFICATIONS) !=
            android.content.pm.PackageManager.PERMISSION_GRANTED
        ) {
            requestPermissions(arrayOf(android.Manifest.permission.POST_NOTIFICATIONS), 0x2A12)
        }

        if (viewModel.transportMode.isBle && !viewModel.hasBlePermissions()) {
            blePermissionLauncher.launch(viewModel.requiredBlePermissions())
        }

        setContent {
            var currentScreen by remember { mutableStateOf(ScreenState.SPLASH) }
            var settingsVisible by remember { mutableStateOf(false) }
            val systemTheme = isSystemInDarkTheme()
            var isDarkMode by remember { mutableStateOf(systemTheme) }

            // Permission dialog requests triggered by the view model after
            // the first composition (transport change, connect tap).
            val blePermissionRequest = viewModel.blePermissionRequest
            LaunchedEffect(blePermissionRequest) {
                if (blePermissionRequest > 0) {
                    blePermissionLauncher.launch(viewModel.requiredBlePermissions())
                }
            }

            // OTA: pick the .bin together with its .ota.json sidecar. Parsing
            // happens off the main thread; the session reader performs the
            // actual upload so two coroutines never share the TLS stream.
            val otaLauncher = rememberLauncherForActivityResult(
                OpenFirmwareDocuments()
            ) { uris ->
                if (!uris.isNullOrEmpty()) {
                    viewModel.onFirmwareFilesPicked(uris)
                }
            }

            ESP32_CtrlTheme(darkTheme = isDarkMode) {
                Surface(
                    modifier = Modifier.fillMaxSize(),
                    color = MaterialTheme.colorScheme.background
                ) {
                    when {
                        currentScreen == ScreenState.SPLASH ->
                            SplashScreen { currentScreen = ScreenState.LIST }
                        settingsVisible ->
                            SettingsScreen(
                                devices = viewModel.devices,
                                transportMode = viewModel.transportMode,
                                isDarkMode = isDarkMode,
                                onThemeToggle = { isDarkMode = !isDarkMode },
                                onTransportChange = viewModel::onTransportChange,
                                onOtaClick = {
                                    // Show only firmware files: the picker hides
                                    // photos, videos and music.
                                    otaLauncher.launch(
                                        arrayOf("application/octet-stream", "application/json")
                                    )
                                },
                                pcHost = viewModel.pcFirmwareHost,
                                onPcHostChange = viewModel::onPcHostChange,
                                firmwareList = viewModel.pcFirmwareList,
                                firmwareStatus = viewModel.pcFirmwareStatus,
                                firmwareBusy = viewModel.pcFirmwareBusy,
                                onPcListLoad = {
                                    viewModel.loadPcFirmwareList(viewModel.pcFirmwareHost)
                                },
                                onPcImageClick = { info -> viewModel.fetchFromPc(info) },
                                onBack = { settingsVisible = false }
                            )
                        else -> MainScreen(
                            devices = viewModel.devices,
                            transportMode = viewModel.transportMode,
                            onSettingsClick = {
                                settingsVisible = true
                                viewModel.onSettingsOpened()
                            },
                            onConnectClick = viewModel::onConnectClick,
                            onDisconnectClick = viewModel::onDisconnectClick
                        )
                    }
                }
            }
        }
    }

    /** Restart the BLE scan when the user turns Bluetooth on and returns. */
    override fun onResume() {
        super.onResume()
        if (!isCloneUser()) viewModel.onUiResume()
    }

    /** Stop scanning while the activity is not visible to save battery. */
    override fun onStop() {
        super.onStop()
        if (!isCloneUser()) viewModel.onUiStop()
    }
}
