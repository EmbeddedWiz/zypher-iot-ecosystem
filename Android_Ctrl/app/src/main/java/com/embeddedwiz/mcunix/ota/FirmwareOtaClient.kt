/**
 * @file FirmwareOtaClient.kt
 * @brief Uploads a signed firmware image over an authenticated TLS session.
 *
 * Wire flow mirrors ESP `ota_service`:
 *   OTA_BEGIN{size, version, sha256, DER signature} -> device verifies the
 *   manifest signature before touching flash; then 2 KB OTA_DATA chunks with
 *   offset+length; OTA_END triggers digest check, slot switch and reboot.
 *
 * The sidecar produced by tools/tls/sign_firmware.py carries
 * {version, size, sha256(hex), signature(base64)}. The image digest is
 * re-computed locally so a mismatched pair is rejected before any upload.
 */

package com.embeddedwiz.mcunix.ota

import android.content.ContentUris
import android.content.ContentValues
import android.content.Context
import android.net.Uri
import android.os.Build
import android.os.Environment
import android.provider.MediaStore
import android.provider.OpenableColumns
import android.util.Log
import androidx.annotation.RequiresApi
import com.embeddedwiz.mcunix.AppConfig
import com.embeddedwiz.mcunix.ZypherProtocol
import com.embeddedwiz.mcunix.security.FirmwareTrust
import com.embeddedwiz.mcunix.transport.ControlTransport
import org.json.JSONObject
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.IOException
import java.io.InputStream
import java.net.HttpURLConnection
import java.net.SocketTimeoutException
import java.net.URL
import java.net.URLEncoder
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.MessageDigest
import java.util.Base64

/** @brief Parsed and locally validated firmware + signature. */
class FirmwareImage(
    val bytes: ByteArray,
    val version: Int,
    val sha256: ByteArray,
    val signature: ByteArray,
    val sidecarJson: String = ""
) {
    init {
        require(sha256.size == 32) { "SHA-256 digest must be 32 bytes" }
        require(signature.size in 1..72) { "DER signature must fit 72 bytes" }
    }

    val versionString: String
        get() = "%d.%d.%03d".format(
            (version shr 16) and 0xFF,
            (version shr 8) and 0xFF,
            version and 0xFF
        )

    companion object {
        /**
         * @brief Build from the binary and its `.ota.json` sidecar text.
         *
         * Verifies SHA-256(bin) == sidecar.sha256, then the ECDSA signature
         * with the pinned firmware key. A tampered or unsigned pair never
         * reaches the device, no matter how the files were delivered.
         */
        fun fromSidecar(context: Context, binBytes: ByteArray, sidecarJson: String): FirmwareImage {
            val json = JSONObject(sidecarJson)
            val version = json.getInt("version")
            val size = json.getInt("size")
            val digest = hexToBytes(json.getString("sha256"))
            val signature = Base64.getDecoder().decode(json.getString("signature"))

            require(size == binBytes.size) {
                "sidecar size $size != binary size ${binBytes.size}"
            }
            val actual = MessageDigest.getInstance("SHA-256").digest(binBytes)
            require(actual.contentEquals(digest)) { "sidecar SHA-256 does not match the binary" }
            FirmwareTrust.requireValid(context, size, version, digest, signature)

            return FirmwareImage(binBytes, version, digest, signature, sidecarJson)
        }

        private fun hexToBytes(hex: String): ByteArray {
            require(hex.length % 2 == 0) { "odd hex length" }
            return ByteArray(hex.length / 2) { i ->
                hex.substring(i * 2, i * 2 + 2).toInt(16).toByte()
            }
        }
    }
}

/** @brief One signed image offered by the PC helper server. */
class PcFirmwareInfo(
    val id: String,
    val name: String,
    val version: Int,
    val versionString: String,
    val size: Int,
    val date: String,
    val source: String
)

object FirmwareOtaClient {
    /** @brief Must not exceed OtaDataPacket::MAX_CHUNK on the device. */
    private const val CHUNK = 2048

    /** @brief Device sends one status per this many data chunks. */
    private const val STATUS_EVERY_CHUNKS = 8

    /** @brief Maximum firmware image size (one 2 MB OTA slot). */
    private const val MAX_IMAGE_BYTES = 2 * 1024 * 1024
    private const val MAX_MANIFEST_BYTES = 64 * 1024
    private const val MAX_LIST_BYTES = 256 * 1024

    private const val BEGIN_SIZE = 114 // OtaBeginPacket
    private const val DATA_HEADER = 7  // type + offset + len

    private data class OtaStatus(val status: Int, val written: Int, val error: Int)

    /**
     * @brief Pick the binary and sidecar out of a multi-file selection.
     *
     * Selecting only the .bin is enough: the matching .ota.json is looked up
     * in Downloads when it was not selected explicitly.
     *
     * @throws IOException when the selection or the pair is invalid.
     */
    fun loadFromDocuments(context: Context, uris: List<Uri>): FirmwareImage {
        var bin: ByteArray? = null
        var binName: String? = null
        var sidecar: String? = null

        for (uri in uris) {
            val name = displayName(context, uri) ?: uri.lastPathSegment.orEmpty()
            val isJson = name.endsWith(".json", ignoreCase = true)
            val isBin = name.endsWith(".bin", ignoreCase = true)
            if (!isJson && !isBin) continue
            val input = context.contentResolver.openInputStream(uri) ?: continue
            if (isJson) {
                sidecar = input.use {
                    readLimited(it, MAX_MANIFEST_BYTES, "sidecar").toString(Charsets.UTF_8)
                }
            } else {
                bin = input.use { readLimited(it, MAX_IMAGE_BYTES, "firmware image") }
                binName = name
            }
        }

        val image = bin ?: throw IOException("no .bin selected")
        var json = sidecar
        if (json == null && binName != null && Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            json = findSidecarInDownloads(context, "$binName.ota.json")
        }
        val sidecarText = json ?: throw IOException(
            "sidecar .ota.json not found for the selected .bin; " +
                "select both files or keep them in Downloads/Zypher"
        )
        return FirmwareImage.fromSidecar(context, image, sidecarText)
    }

    /**
     * @brief Find a sidecar saved earlier by [saveToDownloads] (API 29+).
     *
     * @return sidecar text, or null when the file is absent.
     */
    @RequiresApi(Build.VERSION_CODES.Q)
    private fun findSidecarInDownloads(context: Context, fileName: String): String? {
        val resolver = context.contentResolver
        val projection = arrayOf(MediaStore.Downloads._ID)
        resolver.query(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI,
            projection,
            "${MediaStore.Downloads.DISPLAY_NAME}=?",
            arrayOf(fileName),
            null
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val uri = ContentUris.withAppendedId(
                    MediaStore.Downloads.EXTERNAL_CONTENT_URI,
                    cursor.getLong(0)
                )
                return resolver.openInputStream(uri)?.use {
                    it.readBytes().toString(Charsets.UTF_8)
                }
            }
        }
        return null
    }

    /**
     * @brief Ask the PC helper for the list of signed images.
     * @throws IOException on a bad answer or a network error.
     */
    fun listFromPc(host: String, port: Int = 8080): List<PcFirmwareInfo> {
        val localHost = requireLocalHost(host)
        val body = httpGet("http://$localHost:$port/list", timeoutMs = 8_000, maxBytes = MAX_LIST_BYTES)
        val images = JSONObject(body.toString(Charsets.UTF_8)).getJSONArray("images")
        return (0 until images.length()).map { index ->
            val item = images.getJSONObject(index)
            PcFirmwareInfo(
                id = item.getString("id"),
                name = item.getString("name"),
                version = item.getInt("version"),
                versionString = item.getString("version_string"),
                size = item.getInt("size"),
                date = item.optString("date", ""),
                source = item.optString("source", "")
            )
        }
    }

    /**
     * @brief Pull one signed image from the PC helper server.
     *
     * With [imageId] null the server returns its newest image (old app
     * behaviour). The channel is plain HTTP on the LAN: firmware is public,
     * and tampering is impossible without the offline signing key —
     * [FirmwareImage.fromSidecar] verifies the pinned ECDSA signature, and
     * the device verifies it again in OTA_BEGIN.
     */
    fun fetchFromPc(
        context: Context,
        host: String,
        port: Int = 8080,
        imageId: String? = null
    ): FirmwareImage {
        val localHost = requireLocalHost(host)
        val base = "http://$localHost:$port"
        val query = if (imageId.isNullOrEmpty()) {
            ""
        } else {
            "?image=" + URLEncoder.encode(imageId, "UTF-8")
        }
        val manifest = httpGet("$base/manifest$query", timeoutMs = 8_000, maxBytes = MAX_MANIFEST_BYTES)
        val image = httpGet("$base/image$query", timeoutMs = 60_000, maxBytes = MAX_IMAGE_BYTES)
        return FirmwareImage.fromSidecar(context, image, manifest.toString(Charsets.UTF_8))
    }

    /**
     * @brief Copy the image and its sidecar to Downloads/Zypher.
     *
     * The system picker browses only well-known directories, so a copy in
     * Downloads remains accessible. Returns the stored path for the UI, or
     * null if saving failed.
     */
    fun saveToDownloads(context: Context, image: FirmwareImage): String? {
        val base = "zypher-fw-${image.versionString}"
        val binName = "$base.bin"
        val jsonName = "$base.bin.ota.json"
        val json = image.sidecarJson.toByteArray(Charsets.UTF_8)
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            val bin = saveViaMediaStore(context, binName, "application/octet-stream", image.bytes)
            saveViaMediaStore(context, jsonName, "application/json", json)
            if (bin != null) "Downloads/Zypher/$binName" else null
        } else {
            // Android 8-9: app-specific folder, no permission needed.
            val dir = File(context.getExternalFilesDir(Environment.DIRECTORY_DOWNLOADS), "Zypher")
            if (!dir.isDirectory && !dir.mkdirs()) return null
            File(dir, binName).writeBytes(image.bytes)
            File(dir, jsonName).writeBytes(json)
            dir.absolutePath
        }
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private fun saveViaMediaStore(
        context: Context,
        name: String,
        mime: String,
        data: ByteArray
    ): Uri? {
        val resolver = context.contentResolver
        val relative = Environment.DIRECTORY_DOWNLOADS + "/Zypher"
        // Replace any previous copy to avoid duplicated names ("file (1).bin").
        resolver.delete(
            MediaStore.Downloads.EXTERNAL_CONTENT_URI,
            "${MediaStore.Downloads.RELATIVE_PATH}=? AND ${MediaStore.Downloads.DISPLAY_NAME}=?",
            arrayOf("$relative/", name)
        )
        val values = ContentValues().apply {
            put(MediaStore.Downloads.DISPLAY_NAME, name)
            put(MediaStore.Downloads.MIME_TYPE, mime)
            put(MediaStore.Downloads.RELATIVE_PATH, relative)
            put(MediaStore.Downloads.IS_PENDING, 1)
        }
        val uri = resolver.insert(MediaStore.Downloads.EXTERNAL_CONTENT_URI, values) ?: return null
        resolver.openOutputStream(uri)?.use { it.write(data) } ?: return null
        values.clear()
        values.put(MediaStore.Downloads.IS_PENDING, 0)
        resolver.update(uri, values, null, null)
        return uri
    }

    /**
     * @brief Check that the PC firmware server is on a local address.
     *
     * Android network security config cannot express RFC 1918 address ranges,
     * so the app keeps cleartext enabled and rejects public hosts here.
     */
    private fun requireLocalHost(raw: String): String {
        val host = raw.trim()
        if (host.isEmpty()) throw IOException("PC firmware host is empty")
        val lower = host.lowercase()
        if (lower == "localhost" || lower == "::1" || lower == "[::1]") return host

        val parts = lower.split(".")
        if (parts.size == 4) {
            val validIpv4 = parts.all { p -> p.isNotEmpty() && p.length <= 3 && p.all(Char::isDigit) }
            if (validIpv4) {
                val octets = parts.map { it.toInt() }
                if (octets.all { it in 0..255 }) {
                    val first = octets[0]
                    val second = octets[1]
                    val local = first == 10 || first == 127 ||
                        (first == 172 && second in 16..31) ||
                        (first == 192 && second == 168) ||
                        (first == 169 && second == 254)
                    if (local) return host
                }
            }
            throw IOException("PC firmware host must be on the local network: $host")
        }

        val labels = lower.split(".")
        val validLabels = labels.all { label ->
            label.isNotEmpty() && label.length <= 63 &&
                label.all { c -> c in 'a'..'z' || c in '0'..'9' || c == '-' } &&
                !label.startsWith('-') && !label.endsWith('-')
        }
        val localName = validLabels &&
            (labels.size == 1 || lower.endsWith(".local") ||
                lower.endsWith(".lan") || lower.endsWith(".home.arpa"))
        if (!localName) {
            throw IOException("PC firmware host must be on the local network: $host")
        }
        return host
    }

    private fun httpGet(url: String, timeoutMs: Int, maxBytes: Int): ByteArray {
        val connection = URL(url).openConnection() as HttpURLConnection
        connection.connectTimeout = minOf(timeoutMs, 8_000)
        connection.readTimeout = timeoutMs
        connection.useCaches = false
        try {
            if (connection.responseCode != HttpURLConnection.HTTP_OK) {
                throw IOException("HTTP ${connection.responseCode} from $url")
            }
            val declared = connection.contentLengthLong
            if (declared > maxBytes) {
                throw IOException("HTTP response from $url is too large: $declared bytes")
            }
            return connection.inputStream.use { readLimited(it, maxBytes, url) }
        } finally {
            connection.disconnect()
        }
    }

    /** @brief Read a stream and reject it once it grows over @p maxBytes. */
    private fun readLimited(input: InputStream, maxBytes: Int, what: String): ByteArray {
        val out = ByteArrayOutputStream()
        val buffer = ByteArray(8192)
        while (true) {
            val read = input.read(buffer)
            if (read < 0) break
            if (out.size() + read > maxBytes) {
                throw IOException("$what exceeds $maxBytes bytes")
            }
            out.write(buffer, 0, read)
        }
        return out.toByteArray()
    }

    private fun displayName(context: Context, uri: Uri): String? =
        context.contentResolver.query(uri, null, null, null, null)?.use { cursor ->
            if (!cursor.moveToFirst()) return@use null
            val index = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
            if (index >= 0) cursor.getString(index) else null
        }

    /**
     * @brief Blocking upload; call on Dispatchers.IO.
     * @throws IOException on rejection, disconnect or timeout.
     */
    suspend fun upload(
        session: ControlTransport,
        image: FirmwareImage,
        onProgress: suspend (Int) -> Unit
    ) {
        val begin = ByteBuffer.allocate(BEGIN_SIZE).order(ByteOrder.LITTLE_ENDIAN)
        begin.put(ZypherProtocol.PacketType.OTA_BEGIN.id)
        begin.putInt(image.bytes.size)
        begin.putInt(image.version)
        begin.put(image.sha256)
        begin.put(image.signature.size.toByte())
        begin.put(image.signature)
        session.sendFrame(ZypherProtocol.PacketType.OTA_BEGIN.id, begin.array())

        val accepted = awaitStatus(session, 30_000)
        if (accepted.error != 0) throw IOException("OTA begin rejected (err ${accepted.error})")

        var offset = 0
        var chunks = 0
        while (offset < image.bytes.size) {
            val n = minOf(CHUNK, image.bytes.size - offset)
            val frame = ByteBuffer.allocate(DATA_HEADER + n).order(ByteOrder.LITTLE_ENDIAN)
            frame.put(ZypherProtocol.PacketType.OTA_DATA.id)
            frame.putInt(offset)
            frame.putShort(n.toShort())
            frame.put(image.bytes, offset, n)
            session.sendFrame(ZypherProtocol.PacketType.OTA_DATA.id, frame.array())

            offset += n
            chunks++
            if (chunks % STATUS_EVERY_CHUNKS == 0) {
                val status = awaitStatus(session, 30_000)
                if (status.error != 0) throw IOException("OTA write rejected (err ${status.error})")
                onProgress((offset * 100) / image.bytes.size)
            }
        }

        val endPayload = byteArrayOf(ZypherProtocol.PacketType.OTA_END.id)
        session.sendFrame(ZypherProtocol.PacketType.OTA_END.id, endPayload)

        // The device verifies the digest, switches the slot and reboots. The
        // reboot can close the connection before the final status reaches the
        // phone; discovery reports the installed version after reconnecting.
        val done = try {
            awaitStatus(session, 60_000)
        } catch (e: SocketTimeoutException) {
            throw e
        } catch (e: IOException) {
            Log.i(
                AppConfig.LOG_TAG,
                "Final OTA status was lost to the device reboot: ${e.message}"
            )
            null
        }
        if (done != null && done.status != 1) {
            throw IOException("OTA finalize failed (err ${done.error})")
        }
        onProgress(100)
    }

    /** @brief Read frames until an OTA_STATUS arrives, ignoring telemetry. */
    private fun awaitStatus(session: ControlTransport, timeoutMs: Long): OtaStatus {
        val deadline = System.currentTimeMillis() + timeoutMs
        while (System.currentTimeMillis() < deadline) {
            val frame = try {
                session.readFrame()
            } catch (_: SocketTimeoutException) {
                continue
            }
            if (frame.type != ZypherProtocol.PacketType.OTA_STATUS.id ||
                frame.payload.size < 7
            ) {
                continue
            }
            val bb = ByteBuffer.wrap(frame.payload).order(ByteOrder.LITTLE_ENDIAN)
            bb.get()
            val status = bb.get().toInt() and 0xFF
            val written = bb.int
            val error = bb.get().toInt() and 0xFF
            return OtaStatus(status, written, error)
        }
        throw IOException("timeout waiting for OTA_STATUS")
    }
}
