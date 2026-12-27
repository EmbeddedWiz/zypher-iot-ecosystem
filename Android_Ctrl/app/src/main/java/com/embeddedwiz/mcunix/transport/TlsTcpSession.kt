/**
 * @file TlsTcpSession.kt
 * @brief Client side of the secure transport: TLS 1.2/1.3 over TCP.
 *
 * The socket trusts only the project CA (ZypherCaTrust) and additionally
 * verifies the serial and SHA-256 prefix announced in discovery. Framing is
 * the shared FrameCodec so the ESP sees exactly the same bytes.
 */

package com.embeddedwiz.mcunix.transport

import com.embeddedwiz.mcunix.framing.FrameCodec
import com.embeddedwiz.mcunix.security.ZypherIdentityVerifier
import java.io.IOException
import java.net.InetSocketAddress
import java.security.cert.X509Certificate
import javax.net.ssl.SSLSocket
import javax.net.ssl.SSLSocketFactory

class TlsTcpSession(
    private val factory: SSLSocketFactory,
    private val host: String,
    private val port: Int,
    private val expectedSerial: String,
    private val expectedFingerprint: ByteArray?
) : ControlTransport {

    override val kind: TransportKind = TransportKind.TLS_TCP
    companion object {
        /** @brief Socket read timeout after the handshake (ms). */
        const val READ_TIMEOUT_MS = 2000
    }

    private var socket: SSLSocket? = null

    @Volatile var negotiatedProtocol: String = ""
        private set
    @Volatile var cipherSuite: String = ""
        private set
    @Volatile var certificate: X509Certificate? = null
        private set

    /**
     * @brief Connect and perform the handshake with identity checks.
     * @throws IOException / SSLException on any failure.
     */
    fun connect(timeoutMs: Int = 10000): X509Certificate {
        val ssl = factory.createSocket() as SSLSocket
        ssl.useClientMode = true
        ssl.connect(InetSocketAddress(host, port), timeoutMs)
        ssl.soTimeout = timeoutMs
        ssl.tcpNoDelay = true

        // TLS 1.3 exists only on API 29+; older devices fall back to TLS 1.2.
        val supported = ssl.supportedProtocols.toSet()
        val wanted = listOf("TLSv1.3", "TLSv1.2").filter { it in supported }
        if (wanted.isEmpty()) {
            ssl.close()
            throw IOException("no supported TLS version")
        }
        ssl.enabledProtocols = wanted.toTypedArray()

        try {
            ssl.startHandshake()
            val peer = ssl.session.peerCertificates.firstOrNull() as? X509Certificate
                ?: throw IOException("server did not present a certificate")
            ZypherIdentityVerifier.verify(peer, expectedSerial, expectedFingerprint)

            // The handshake may take longer than a normal read: after it is
            // done, poll frames on a short timeout so callers (readers, OTA)
            // can react within ~2 s.
            ssl.soTimeout = READ_TIMEOUT_MS

            negotiatedProtocol = ssl.session.protocol
            cipherSuite = ssl.session.cipherSuite
            certificate = peer
            socket = ssl
            return peer
        } catch (e: Exception) {
            runCatching { ssl.close() }
            throw e
        }
    }

    /** @brief Send one framed packet. */
    @Synchronized
    override fun sendFrame(type: Byte, payload: ByteArray) {
        val out = socket?.outputStream ?: throw IOException("session closed")
        out.write(FrameCodec.encodeHeader(payload.size, type))
        out.write(payload)
        out.flush()
    }

    /** @brief Blocking read of one frame (honours soTimeout). */
    override fun readFrame(): FrameCodec.Frame {
        val input = socket?.inputStream ?: throw IOException("session closed")
        return FrameCodec.readFrame(input)
    }

    override fun isClosed(): Boolean = socket?.isClosed != false

    override fun close() {
        val ssl = socket ?: return
        socket = null
        runCatching { ssl.close() }
    }
}
