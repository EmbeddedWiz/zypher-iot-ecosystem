/**
 * @file TransportPolicyTest.kt
 * @brief Tests for the transport choice and OTA target selection rules.
 */

package com.embeddedwiz.mcunix

import com.embeddedwiz.mcunix.network.OtaPolicy
import com.embeddedwiz.mcunix.transport.TransportMode
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Test

class TransportPolicyTest {

    private fun device(
        id: String,
        capabilities: Int = 0,
        wifiOnline: Boolean = false,
        ip: String = "",
        linkKind: String = "",
        connected: Boolean = false,
        secure: Boolean = false,
        otaState: String = ""
    ): Esp32S3Control = Esp32S3Control(id, "Node-$id").apply {
        this.capabilities = capabilities
        this.wifiOnline = wifiOnline
        this.ipAddress = ip
        this.linkKind = linkKind
        this.isConnected = connected
        this.isSecure = secure
        this.otaState = otaState
    }

    @Test
    fun useTlsForIpFollowsModeAndCapability() {
        val tls = device("1", capabilities = ZypherProtocol.Capability.TLS_TCP)
        val legacy = device("2", capabilities = ZypherProtocol.Capability.PLAIN_UDP)
        assertFalse(useTlsForIp(null, TransportMode.TLS_TCP))
        assertFalse(useTlsForIp(tls, TransportMode.PLAIN_UDP))
        assertTrue(useTlsForIp(tls, TransportMode.TLS_TCP))
        assertTrue(useTlsForIp(tls, TransportMode.BT_PLAIN))
        assertTrue(useTlsForIp(tls, TransportMode.BT_SECURE))
        assertFalse(useTlsForIp(legacy, TransportMode.TLS_TCP))
        assertFalse(useTlsForIp(legacy, TransportMode.BT_SECURE))
    }

    @Test
    fun otaCandidatesRequireWifiOtaCapabilityAndIp() {
        val ota = ZypherProtocol.Capability.OTA
        val good = device("1", capabilities = ota, wifiOnline = true, ip = "192.168.1.15")
        val noCap = device("2", wifiOnline = true, ip = "192.168.1.16")
        val offline = device("3", capabilities = ota, wifiOnline = false, ip = "192.168.1.17")
        val noIp = device("4", capabilities = ota, wifiOnline = true, ip = "")
        val onBt = device(
            "5", capabilities = ota, wifiOnline = true, ip = "192.168.1.18", linkKind = "BT"
        )
        val list = listOf<SmartDeviceControl>(good, noCap, offline, noIp, onBt)
        assertEquals(listOf(good), OtaPolicy.candidates(list))
    }

    @Test
    fun pickTargetPrefersConnectedSecureDevice() {
        val ota = ZypherProtocol.Capability.OTA
        val plain = device("1", capabilities = ota, wifiOnline = true, ip = "192.168.1.15")
        val secure = device(
            "2", capabilities = ota, wifiOnline = true, ip = "192.168.1.16",
            linkKind = "TLS", connected = true, secure = true
        )
        assertSame(secure, OtaPolicy.pickTarget(listOf(plain, secure)))
    }

    @Test
    fun pickTargetSkipsBusyDevices() {
        val ota = ZypherProtocol.Capability.OTA
        val uploading = device(
            "1", capabilities = ota, wifiOnline = true, ip = "192.168.1.15",
            otaState = "uploading 40%"
        )
        val queued = device(
            "2", capabilities = ota, wifiOnline = true, ip = "192.168.1.16",
            otaState = "queued v1.4.005"
        )
        assertNull(OtaPolicy.pickTarget(listOf(uploading, queued)))

        val idle = device("3", capabilities = ota, wifiOnline = true, ip = "192.168.1.17")
        assertSame(idle, OtaPolicy.pickTarget(listOf(uploading, idle)))
    }

    @Test
    fun pickTargetNeedsSingleDeviceWhenNotSecure() {
        val ota = ZypherProtocol.Capability.OTA
        val a = device("1", capabilities = ota, wifiOnline = true, ip = "192.168.1.15")
        val b = device("2", capabilities = ota, wifiOnline = true, ip = "192.168.1.16")
        assertNull(OtaPolicy.pickTarget(listOf(a, b)))
        assertSame(a, OtaPolicy.pickTarget(listOf(a)))
        assertNull(OtaPolicy.pickTarget(emptyList()))
    }
}
