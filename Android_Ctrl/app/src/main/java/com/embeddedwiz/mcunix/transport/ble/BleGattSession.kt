/**
 * @file BleGattSession.kt
 * @brief ControlTransport over a BLE GATT connection (plain or secure pair).
 *
 * The session owns one BluetoothGatt connection. Frames use the same binary
 * framing as UDP/TLS: the writer splits one frame into MTU - 3 chunks, the
 * notifier feeds bytes into BleFrameAssembler and pushes whole frames into a
 * queue. readFrame() throws SocketTimeoutException on an idle read, the same
 * type readSecureLoop already handles for TLS.
 */

package com.embeddedwiz.mcunix.transport.ble

import android.annotation.SuppressLint
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattDescriptor
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Build
import android.util.Log
import com.embeddedwiz.mcunix.framing.FrameCodec
import com.embeddedwiz.mcunix.transport.ControlTransport
import com.embeddedwiz.mcunix.transport.TransportKind
import java.io.EOFException
import java.io.IOException
import java.net.SocketTimeoutException
import java.util.UUID
import java.util.concurrent.CountDownLatch
import java.util.concurrent.LinkedBlockingQueue
import java.util.concurrent.TimeUnit
import java.util.concurrent.atomic.AtomicBoolean
import java.util.concurrent.locks.ReentrantLock
import kotlin.concurrent.withLock

class BleGattSession(
    context: Context,
    address: String,
    private val secure: Boolean
) : ControlTransport {

    override val kind = TransportKind.BLE_GATT

    /** Reason of the last failed connect(); empty after success. */
    @Volatile
    var lastError: String = ""

    /**
     * Round-trip time of the last completed write, in ms (-1 before the
     * first successful write). The Android stack reports the ATT Write
     * Response from the peripheral, so this is a real link round trip that
     * rides on the CONTROL frames we already send; no extra traffic is added.
     */
    @Volatile
    var lastRttMs: Long = -1L
        private set

    private val appContext = context.applicationContext
    private val deviceAddress = address
    private val rxUuid = if (secure) BleIds.SECURE_RX else BleIds.PLAIN_RX
    private val txUuid = if (secure) BleIds.SECURE_TX else BleIds.PLAIN_TX

    private val assembler = BleFrameAssembler()
    private val assemblerLock = Any()
    private val incoming = LinkedBlockingQueue<FrameCodec.Frame>()
    private val writeLock = ReentrantLock()
    private val closed = AtomicBoolean(false)
    private val gattReleased = AtomicBoolean(false)

    @Volatile private var gatt: BluetoothGatt? = null
    @Volatile private var remote: BluetoothDevice? = null
    @Volatile private var rxChar: BluetoothGattCharacteristic? = null
    @Volatile private var txChar: BluetoothGattCharacteristic? = null
    @Volatile private var negotiatedMtu: Int = 23

    @Volatile private var stateLatch = CountDownLatch(0)
    @Volatile private var mtuLatch = CountDownLatch(0)
    @Volatile private var servicesLatch = CountDownLatch(0)
    @Volatile private var notifyLatch = CountDownLatch(0)
    @Volatile private var writeLatch = CountDownLatch(0)

    @Volatile private var servicesStatus = BluetoothGatt.GATT_FAILURE
    @Volatile private var descriptorStatus = BluetoothGatt.GATT_FAILURE
    @Volatile private var writeStatus = BluetoothGatt.GATT_FAILURE
    @Volatile private var connected = false
    @Volatile private var connectStatus = BluetoothGatt.GATT_FAILURE

    /** Negotiated ATT MTU (23 until onMtuChanged says otherwise). */
    val mtu: Int
        get() = negotiatedMtu

    private val callback = object : BluetoothGattCallback() {
        override fun onConnectionStateChange(g: BluetoothGatt, status: Int, newState: Int) {
            if (newState == BluetoothProfile.STATE_CONNECTED) {
                connected = true
                connectStatus = status
                stateLatch.countDown()
            } else if (newState == BluetoothProfile.STATE_DISCONNECTED) {
                connectStatus = status
                connected = false
                markClosed()
                releaseGatt()
                stateLatch.countDown()
            }
        }

        override fun onMtuChanged(g: BluetoothGatt, mtu: Int, status: Int) {
            if (status == BluetoothGatt.GATT_SUCCESS) {
                negotiatedMtu = mtu.coerceAtLeast(23)
            }
            mtuLatch.countDown()
        }

        override fun onServicesDiscovered(g: BluetoothGatt, status: Int) {
            servicesStatus = status
            servicesLatch.countDown()
        }

        override fun onDescriptorWrite(
            g: BluetoothGatt,
            descriptor: BluetoothGattDescriptor,
            status: Int
        ) {
            descriptorStatus = status
            notifyLatch.countDown()
        }

        override fun onCharacteristicWrite(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            status: Int
        ) {
            if (characteristic.uuid == rxUuid) {
                writeStatus = status
                writeLatch.countDown()
            }
        }

        @Deprecated("Used on API < 33")
        override fun onCharacteristicChanged(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic
        ) {
            @Suppress("DEPRECATION")
            val value = characteristic.value ?: return
            if (characteristic.uuid == txUuid) onNotify(value)
        }

        override fun onCharacteristicChanged(
            g: BluetoothGatt,
            characteristic: BluetoothGattCharacteristic,
            value: ByteArray
        ) {
            if (characteristic.uuid == txUuid) onNotify(value)
        }
    }

    /**
     * Connect, negotiate MTU, discover the service and subscribe to TX.
     * In secure mode the device is also bonded first, because the secure RX
     * and TX characteristics require an encrypted link.
     */
    @SuppressLint("MissingPermission")
    fun connect(timeoutMs: Long = 8000): Boolean {
        if (closed.get()) {
            lastError = "session already closed"
            return false
        }
        val manager = appContext.getSystemService(Context.BLUETOOTH_SERVICE) as? BluetoothManager
        val adapter = manager?.adapter
        if (adapter == null || !adapter.isEnabled) {
            lastError = "Bluetooth is off"
            return false
        }
        val device = try {
            adapter.getRemoteDevice(deviceAddress)
        } catch (e: IllegalArgumentException) {
            lastError = "invalid BLE address"
            return false
        }
        remote = device

        stateLatch = CountDownLatch(1)
        try {
            gatt = device.connectGatt(appContext, false, callback, BluetoothDevice.TRANSPORT_LE)
        } catch (e: SecurityException) {
            lastError = "Bluetooth permission missing"
            return false
        }
        val g = gatt
        if (g == null) {
            lastError = "connectGatt failed"
            return false
        }
        if (!stateLatch.await(timeoutMs, TimeUnit.MILLISECONDS) || !connected) {
            lastError = if (connectStatus == BluetoothGatt.GATT_SUCCESS) "connect timeout"
            else "connect failed ($connectStatus)"
            close()
            return false
        }

        // High connection priority keeps the 80 ms CONTROL cadence responsive.
        runCatching { g.requestConnectionPriority(BluetoothGatt.CONNECTION_PRIORITY_HIGH) }

        if (secure && !ensureBonded(device, 12000L)) {
            lastError = if (closed.get()) "link lost during pairing" else "pairing failed"
            close()
            return false
        }

        mtuLatch = CountDownLatch(1)
        val mtuRequested = try {
            g.requestMtu(517)
        } catch (_: SecurityException) {
            false
        }
        if (!mtuRequested) {
            mtuLatch.countDown()
        } else {
            mtuLatch.await(2000, TimeUnit.MILLISECONDS)
        }

        servicesLatch = CountDownLatch(1)
        servicesStatus = BluetoothGatt.GATT_FAILURE
        val discoveryStarted = try {
            g.discoverServices()
        } catch (_: SecurityException) {
            false
        }
        if (!discoveryStarted || !servicesLatch.await(3000, TimeUnit.MILLISECONDS) ||
            servicesStatus != BluetoothGatt.GATT_SUCCESS
        ) {
            lastError = "service discovery failed"
            close()
            return false
        }

        val service = g.getService(BleIds.SERVICE)
        val rx = service?.getCharacteristic(rxUuid)
        val tx = service?.getCharacteristic(txUuid)
        if (rx == null || tx == null) {
            lastError = "BLE service not found"
            close()
            return false
        }
        rxChar = rx
        txChar = tx

        if (!enableNotifications(g, tx)) {
            lastError = "notifications failed ($descriptorStatus)"
            close()
            return false
        }
        lastError = ""
        return true
    }

    @SuppressLint("MissingPermission")
    private fun ensureBonded(device: BluetoothDevice, timeoutMs: Long): Boolean {
        if (device.bondState == BluetoothDevice.BOND_BONDED) return true
        if (device.bondState != BluetoothDevice.BOND_BONDING) {
            runCatching { device.createBond() }
        }
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline && !closed.get()) {
            if (device.bondState == BluetoothDevice.BOND_BONDED) return true
            try {
                Thread.sleep(100)
            } catch (_: InterruptedException) {
                return false
            }
        }
        return device.bondState == BluetoothDevice.BOND_BONDED
    }

    @SuppressLint("MissingPermission")
    private fun enableNotifications(g: BluetoothGatt, tx: BluetoothGattCharacteristic): Boolean {
        val cccd = tx.getDescriptor(CCCD_UUID)
        if (cccd == null) {
            descriptorStatus = BluetoothGatt.GATT_FAILURE
            return false
        }
        try {
            g.setCharacteristicNotification(tx, true)
        } catch (_: SecurityException) {
            descriptorStatus = BluetoothGatt.GATT_FAILURE
            return false
        }
        notifyLatch = CountDownLatch(1)
        descriptorStatus = BluetoothGatt.GATT_FAILURE
        val started = try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                g.writeDescriptor(cccd, BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE) ==
                    BluetoothGatt.GATT_SUCCESS
            } else {
                @Suppress("DEPRECATION")
                run {
                    cccd.value = BluetoothGattDescriptor.ENABLE_NOTIFICATION_VALUE
                    g.writeDescriptor(cccd)
                }
            }
        } catch (_: SecurityException) {
            false
        }
        if (!started) return false
        if (!notifyLatch.await(5000, TimeUnit.MILLISECONDS)) return false
        return descriptorStatus == BluetoothGatt.GATT_SUCCESS
    }

    override fun sendFrame(type: Byte, payload: ByteArray) {
        if (closed.get()) throw IOException("ble session closed")
        val g = gatt ?: throw IOException("ble not connected")
        val rx = rxChar ?: throw IOException("ble rx characteristic missing")
        val frame = FrameCodec.encodeHeader(payload.size, type) + payload
        writeLock.withLock {
            if (closed.get()) throw IOException("ble session closed")
            val rttStartNs = System.nanoTime()
            val chunkSize = (negotiatedMtu - 3).coerceAtLeast(20)
            var offset = 0
            while (offset < frame.size) {
                val n = minOf(chunkSize, frame.size - offset)
                val chunk = frame.copyOfRange(offset, offset + n)
                writeLatch = CountDownLatch(1)
                writeStatus = BluetoothGatt.GATT_FAILURE
                val started = writeChunk(g, rx, chunk)
                if (!started) throw IOException("ble write failed")
                if (!writeLatch.await(700, TimeUnit.MILLISECONDS)) {
                    throw IOException("ble write timeout")
                }
                if (writeStatus != BluetoothGatt.GATT_SUCCESS) {
                    throw IOException("ble write status $writeStatus")
                }
                offset += n
            }
            lastRttMs = (System.nanoTime() - rttStartNs) / 1_000_000L
        }
    }

    @SuppressLint("MissingPermission")
    private fun writeChunk(g: BluetoothGatt, rx: BluetoothGattCharacteristic, chunk: ByteArray): Boolean {
        return try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                g.writeCharacteristic(
                    rx,
                    chunk,
                    BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                ) == BluetoothGatt.GATT_SUCCESS
            } else {
                @Suppress("DEPRECATION")
                run {
                    rx.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                    rx.value = chunk
                    g.writeCharacteristic(rx)
                }
            }
        } catch (_: SecurityException) {
            false
        }
    }

    override fun readFrame(): FrameCodec.Frame {
        val frame = incoming.poll(2000, TimeUnit.MILLISECONDS)
        if (frame != null) return frame
        if (closed.get()) throw EOFException("ble link closed")
        throw SocketTimeoutException("ble read timeout")
    }

    override fun isClosed(): Boolean = closed.get()

    override fun close() {
        markClosed()
        releaseGatt()
    }

    private fun onNotify(value: ByteArray) {
        if (closed.get()) return
        synchronized(assemblerLock) {
            try {
                var frame = assembler.feed(value)
                while (frame != null) {
                    incoming.offer(frame)
                    frame = assembler.feed(ByteArray(0))
                }
            } catch (e: Exception) {
                Log.w(TAG, "BLE frame dropped: ${e.message}")
                assembler.reset()
            }
        }
    }

    private fun markClosed() {
        if (closed.compareAndSet(false, true)) {
            incoming.clear()
            synchronized(assemblerLock) { assembler.reset() }
        }
    }

    private fun wakeAllWaiters() {
        stateLatch.countDown()
        mtuLatch.countDown()
        servicesLatch.countDown()
        notifyLatch.countDown()
        writeLatch.countDown()
    }

    @SuppressLint("MissingPermission")
    private fun releaseGatt() {
        if (!gattReleased.compareAndSet(false, true)) {
            wakeAllWaiters()
            return
        }
        val g = gatt
        val tx = txChar
        gatt = null
        rxChar = null
        txChar = null
        if (g != null) {
            try {
                if (tx != null) g.setCharacteristicNotification(tx, false)
            } catch (_: Exception) {}
            try {
                g.disconnect()
            } catch (_: Exception) {}
            try {
                g.close()
            } catch (_: Exception) {}
        }
        wakeAllWaiters()
    }

    private companion object {
        const val TAG = "Zypher_App"
        val CCCD_UUID: UUID = UUID.fromString("00002902-0000-1000-8000-00805f9b34fb")
    }
}
