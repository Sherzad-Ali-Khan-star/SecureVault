package com.securevault.core.crypto

import com.google.crypto.tink.subtle.AesGcmHkdfStreaming
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.InputStream
import java.io.OutputStream
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.MessageDigest
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

data class BackupArchiveHeader(
    val formatVersion: Int = CURRENT_VERSION,
    val vaultId: String,
    val createdAtEpochMs: Long,
    val kdfParams: KdfParams
) {
    fun serialize(): ByteArray {
        val baos = ByteArrayOutputStream(128)
        DataOutputStream(baos).use { out ->
            out.write(MAGIC)
            out.writeInt(formatVersion)
            val idBytes = vaultId.toByteArray(StandardCharsets.UTF_8)
            out.writeInt(idBytes.size)
            out.write(idBytes)
            out.writeLong(createdAtEpochMs)
            val kdfBytes = kdfParams.serialize()
            out.writeInt(kdfBytes.size)
            out.write(kdfBytes)
        }
        return baos.toByteArray()
    }

    companion object {
        const val CURRENT_VERSION = 1
        private val MAGIC = byteArrayOf('S'.code.toByte(), 'V'.code.toByte(), 'B'.code.toByte(), 'K'.code.toByte())

        fun readFrom(input: DataInputStream): BackupArchiveHeader {
            val magic = ByteArray(4)
            input.readFully(magic)
            if (!magic.contentEquals(MAGIC)) {
                throw MalformedEnvelopeException("Invalid backup archive magic")
            }
            val version = input.readInt()
            if (version != CURRENT_VERSION) {
                throw MalformedEnvelopeException("Unsupported backup archive version")
            }
            val idLen = input.readInt()
            if (idLen !in 1..128) throw MalformedEnvelopeException("Invalid backup vault ID")
            val idBytes = ByteArray(idLen).also(input::readFully)
            val createdAt = input.readLong()
            val kdfLen = input.readInt()
            if (kdfLen !in 20..512) throw MalformedEnvelopeException("Invalid backup KDF block")
            val kdfBytes = ByteArray(kdfLen).also(input::readFully)
            return BackupArchiveHeader(
                formatVersion = version,
                vaultId = String(idBytes, StandardCharsets.UTF_8),
                createdAtEpochMs = createdAt,
                kdfParams = KdfParams.deserialize(kdfBytes)
            )
        }
    }
}

/**
 * Cryptographic framing for offline SAF backup archives:
 * `[Header] || [Tink AesGcmHkdfStreaming Payload (AAD = serialized Header)] || [Whole-Archive HMAC-SHA256 (32B)]`
 *
 * Restore verifies the header version AND whole-archive HMAC before decrypting or overwriting anything.
 */
class BackupArchiveCrypto(
    private val kdfEngine: KeyDerivationEngine = DefaultKeyDerivationEngine()
) {

    fun encryptBackup(
        backupPassphrase: SecretChars,
        vaultId: String,
        createdAtEpochMs: Long,
        plaintextArchiveInput: InputStream,
        encryptedArchiveOutput: OutputStream
    ): BackupArchiveHeader {
        val (kdfParams, masterBackupKey) = kdfEngine.deriveNewKeyWithFallback(backupPassphrase)
        return masterBackupKey.use { rootKey ->
            val header = BackupArchiveHeader(
                vaultId = vaultId,
                createdAtEpochMs = createdAtEpochMs,
                kdfParams = kdfParams
            )
            val headerBytes = header.serialize()
            val streamKey = deriveSubkey(rootKey, "SecureVault|BackupStream|v1")
            val macKey = deriveSubkey(rootKey, "SecureVault|BackupHmac|v1")

            try {
                val mac = Mac.getInstance("HmacSHA256")
                macKey.useRaw { rawMac -> mac.init(SecretKeySpec(rawMac, "HmacSHA256")) }

                encryptedArchiveOutput.write(headerBytes)
                mac.update(headerBytes)

                val macTeeOut = MacUpdatingOutputStream(encryptedArchiveOutput, mac)
                val streaming = streamKey.useRaw { rawStream ->
                    AesGcmHkdfStreaming(rawStream, "HmacSha256", 32, SEGMENT_SIZE_BYTES, 0)
                }

                streaming.newEncryptingStream(macTeeOut, headerBytes).use { encOut ->
                    val buffer = ByteArray(64 * 1024)
                    try {
                        while (true) {
                            val read = plaintextArchiveInput.read(buffer)
                            if (read == -1) break
                            encOut.write(buffer, 0, read)
                        }
                    } finally {
                        SecureMemory.wipe(buffer)
                    }
                }

                val wholeArchiveTag = mac.doFinal()
                encryptedArchiveOutput.write(wholeArchiveTag)
                encryptedArchiveOutput.flush()
                header
            } finally {
                streamKey.close()
                macKey.close()
            }
        }
    }

    /**
     * Validates header version and whole-archive HMAC over [totalArchiveLengthBytes] BEFORE streaming
     * decrypted contents to [plaintextArchiveOutput].
     */
    fun verifyAndDecryptBackup(
        backupPassphrase: SecretChars,
        openArchiveStream: () -> InputStream,
        totalArchiveLengthBytes: Long,
        plaintextArchiveOutput: OutputStream
    ): BackupArchiveHeader {
        if (totalArchiveLengthBytes <= HMAC_SIZE_BYTES + 32) {
            throw MalformedEnvelopeException("Backup archive is truncated or empty")
        }

        val payloadEndOffset = totalArchiveLengthBytes - HMAC_SIZE_BYTES

        // Pass 1: Read header, derive keys, verify whole-archive HMAC before touching plaintext output
        val (header, headerBytes, masterBackupKey) = openArchiveStream().use { rawIn ->
            val dataIn = DataInputStream(rawIn)
            val parsedHeader = BackupArchiveHeader.readFrom(dataIn)
            val serializedHeader = parsedHeader.serialize()
            val derivedKey = kdfEngine.deriveKey(backupPassphrase, parsedHeader.kdfParams)
            Triple(parsedHeader, serializedHeader, derivedKey)
        }

        return masterBackupKey.use { rootKey ->
            val streamKey = deriveSubkey(rootKey, "SecureVault|BackupStream|v1")
            val macKey = deriveSubkey(rootKey, "SecureVault|BackupHmac|v1")

            try {
                // Verify whole-archive HMAC over [0 .. payloadEndOffset)
                val mac = Mac.getInstance("HmacSHA256")
                macKey.useRaw { rawMac -> mac.init(SecretKeySpec(rawMac, "HmacSHA256")) }
                val trailingTag = ByteArray(HMAC_SIZE_BYTES)

                openArchiveStream().use { verifyIn ->
                    var remaining = payloadEndOffset
                    val buf = ByteArray(64 * 1024)
                    try {
                        while (remaining > 0) {
                            val toRead = minOf(buf.size.toLong(), remaining).toInt()
                            val read = verifyIn.read(buf, 0, toRead)
                            if (read == -1) throw IntegrityCheckFailedException()
                            mac.update(buf, 0, read)
                            remaining -= read
                        }
                        DataInputStream(verifyIn).readFully(trailingTag)
                    } finally {
                        SecureMemory.wipe(buf)
                    }
                }

                val computedTag = mac.doFinal()
                if (!MessageDigest.isEqual(computedTag, trailingTag)) {
                    throw InvalidPassphraseException()
                }

                // Pass 2: Stream-decrypt authenticated payload (bounded to payloadEndOffset)
                openArchiveStream().use { decryptRawIn ->
                    // Skip header bytes (already serialized & verified)
                    val headerBuf = ByteArray(headerBytes.size)
                    DataInputStream(decryptRawIn).readFully(headerBuf)
                    val ciphertextBytesCount = payloadEndOffset - headerBytes.size
                    val boundedCiphertext = BoundedInputStream(decryptRawIn, ciphertextBytesCount)

                    val streaming = streamKey.useRaw { rawStream ->
                        AesGcmHkdfStreaming(rawStream, "HmacSha256", 32, SEGMENT_SIZE_BYTES, 0)
                    }
                    streaming.newDecryptingStream(boundedCiphertext, headerBytes).use { decIn ->
                        val buf = ByteArray(64 * 1024)
                        try {
                            while (true) {
                                val read = decIn.read(buf)
                                if (read == -1) break
                                plaintextArchiveOutput.write(buf, 0, read)
                            }
                        } finally {
                            SecureMemory.wipe(buf)
                        }
                    }
                }

                header
            } catch (e: GeneralSecurityException) {
                throw IntegrityCheckFailedException(e)
            } finally {
                streamKey.close()
                macKey.close()
            }
        }
    }

    private fun deriveSubkey(rootKey: SecretBytes, info: String): SecretBytes =
        HkdfSha256.deriveKey(
            ikm = rootKey,
            salt = "SecureVault|BackupRootSalt|v1".toByteArray(StandardCharsets.UTF_8),
            info = info.toByteArray(StandardCharsets.UTF_8),
            lengthBytes = 32
        )

    private class MacUpdatingOutputStream(
        private val delegate: OutputStream,
        private val mac: Mac
    ) : OutputStream() {
        override fun write(b: Int) {
            delegate.write(b)
            mac.update(b.toByte())
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            delegate.write(b, off, len)
            mac.update(b, off, len)
        }

        override fun flush() {
            delegate.flush()
        }

        override fun close() {
            delegate.flush()
        }
    }

    private class BoundedInputStream(
        private val delegate: InputStream,
        private var remaining: Long
    ) : InputStream() {
        override fun read(): Int {
            if (remaining <= 0) return -1
            val v = delegate.read()
            if (v >= 0) remaining--
            return v
        }

        override fun read(b: ByteArray, off: Int, len: Int): Int {
            if (remaining <= 0) return -1
            val toRead = minOf(len.toLong(), remaining).toInt()
            val read = delegate.read(b, off, toRead)
            if (read > 0) remaining -= read
            return read
        }
    }

    companion object {
        private const val SEGMENT_SIZE_BYTES = 1_048_576
        private const val HMAC_SIZE_BYTES = 32
    }
}
