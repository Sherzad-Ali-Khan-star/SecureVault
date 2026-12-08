package com.securevault.core.crypto

import com.google.crypto.tink.subtle.AesGcmHkdfStreaming
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.nio.channels.SeekableByteChannel
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException

enum class StreamPurpose(val aadTag: String, val segmentSizeBytes: Int) {
    FILE_BLOB("BLOB", 1_048_576),     // 1 MiB chunks for main file payloads
    THUMBNAIL("THUMB", 65_536),       // 64 KiB chunks for encrypted thumbnails
    TEMP_VIEW("VIEW", 262_144)        // 256 KiB chunks for unavoidable private temp render caches
}

/**
 * Streaming AES-256-GCM encryption via Google Tink [AesGcmHkdfStreaming].
 *
 * Security guarantees:
 * - Random 32-byte HKDF salt + 7-byte random noncePrefix per encrypted stream (zero nonce reuse).
 * - Each segment embeds its monotonic segment index and `isLastSegment` flag in the 12-byte GCM nonce,
 *   making chunk reordering or stream truncation cryptographically undetectable impossible.
 * - Associated Data binds `fileId`, `keyVersion`, and [StreamPurpose] into the HKDF subkey derivation,
 *   preventing swapping ciphertext blobs or thumbnails across files.
 */
class StreamingFileCipher {

    fun encryptStream(
        fdk: FileDataKey,
        fileId: String,
        keyVersion: Int,
        purpose: StreamPurpose,
        plaintextInput: InputStream,
        ciphertextOutput: OutputStream,
        bufferSizeBytes: Int = DEFAULT_IO_BUFFER_BYTES
    ): Long {
        val aad = buildAssociatedData(fileId, keyVersion, purpose)
        val streaming = createStreamingAead(fdk, purpose.segmentSizeBytes)
        val countingOut = CountingOutputStream(ciphertextOutput)
        try {
            streaming.newEncryptingStream(countingOut, aad).use { encryptingStream ->
                val buffer = ByteArray(bufferSizeBytes)
                try {
                    while (true) {
                        val read = plaintextInput.read(buffer)
                        if (read == -1) break
                        encryptingStream.write(buffer, 0, read)
                    }
                } finally {
                    SecureMemory.wipe(buffer)
                }
            }
            return countingOut.bytesWritten
        } catch (e: GeneralSecurityException) {
            throw CryptoExceptionProxy.wrap("Stream encryption failed", e)
        }
    }

    fun decryptStream(
        fdk: FileDataKey,
        fileId: String,
        keyVersion: Int,
        purpose: StreamPurpose,
        ciphertextInput: InputStream,
        plaintextOutput: OutputStream,
        bufferSizeBytes: Int = DEFAULT_IO_BUFFER_BYTES
    ): Long {
        val aad = buildAssociatedData(fileId, keyVersion, purpose)
        val streaming = createStreamingAead(fdk, purpose.segmentSizeBytes)
        var totalWritten = 0L
        val buffer = ByteArray(bufferSizeBytes)
        try {
            streaming.newDecryptingStream(ciphertextInput, aad).use { decryptingStream ->
                while (true) {
                    val read = decryptingStream.read(buffer)
                    if (read == -1) break
                    plaintextOutput.write(buffer, 0, read)
                    totalWritten += read
                }
            }
            return totalWritten
        } catch (e: GeneralSecurityException) {
            throw IntegrityCheckFailedException(e)
        } catch (e: IOException) {
            throw IntegrityCheckFailedException(e)
        } finally {
            SecureMemory.wipe(buffer)
        }
    }

    /**
     * Opens a streaming decrypting [InputStream] for in-memory decoders (images, PDFs).
     * Callers MUST read until EOF (-1) for final-segment truncation verification to complete.
     */
    fun openDecryptingStream(
        fdk: FileDataKey,
        fileId: String,
        keyVersion: Int,
        purpose: StreamPurpose,
        ciphertextInput: InputStream
    ): InputStream {
        val aad = buildAssociatedData(fileId, keyVersion, purpose)
        val streaming = createStreamingAead(fdk, purpose.segmentSizeBytes)
        return try {
            streaming.newDecryptingStream(ciphertextInput, aad)
        } catch (e: GeneralSecurityException) {
            throw IntegrityCheckFailedException(e)
        } catch (e: IOException) {
            throw IntegrityCheckFailedException(e)
        }
    }

    /**
     * Opens a random-access [SeekableByteChannel] for on-the-fly encrypted video streaming
     * in Media3/ExoPlayer without ever writing plaintext to disk.
     */
    fun openSeekableDecryptingChannel(
        fdk: FileDataKey,
        fileId: String,
        keyVersion: Int,
        purpose: StreamPurpose,
        ciphertextChannel: SeekableByteChannel
    ): SeekableByteChannel {
        val aad = buildAssociatedData(fileId, keyVersion, purpose)
        val streaming = createStreamingAead(fdk, purpose.segmentSizeBytes)
        return try {
            streaming.newSeekableDecryptingChannel(ciphertextChannel, aad)
        } catch (e: GeneralSecurityException) {
            throw IntegrityCheckFailedException(e)
        } catch (e: IOException) {
            throw IntegrityCheckFailedException(e)
        }
    }

    fun encryptBytes(
        fdk: FileDataKey,
        fileId: String,
        keyVersion: Int,
        purpose: StreamPurpose,
        plaintext: ByteArray
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream(plaintext.size + 128)
        encryptStream(
            fdk = fdk,
            fileId = fileId,
            keyVersion = keyVersion,
            purpose = purpose,
            plaintextInput = java.io.ByteArrayInputStream(plaintext),
            ciphertextOutput = out
        )
        return out.toByteArray()
    }

    fun decryptBytes(
        fdk: FileDataKey,
        fileId: String,
        keyVersion: Int,
        purpose: StreamPurpose,
        ciphertext: ByteArray
    ): ByteArray {
        val out = java.io.ByteArrayOutputStream(maxOf(64, ciphertext.size))
        decryptStream(
            fdk = fdk,
            fileId = fileId,
            keyVersion = keyVersion,
            purpose = purpose,
            ciphertextInput = java.io.ByteArrayInputStream(ciphertext),
            plaintextOutput = out
        )
        return out.toByteArray()
    }

    private fun createStreamingAead(
        fdk: FileDataKey,
        segmentSizeBytes: Int
    ): AesGcmHkdfStreaming {
        return fdk.useKeyBytes { secret ->
            secret.useRaw { rawFdk ->
                AesGcmHkdfStreaming(
                    rawFdk,
                    "HmacSha256",
                    FileDataKey.KEY_BYTES,
                    segmentSizeBytes,
                    0
                )
            }
        }
    }

    private fun buildAssociatedData(
        fileId: String,
        keyVersion: Int,
        purpose: StreamPurpose
    ): ByteArray {
        require(fileId.isNotBlank()) { "fileId must not be blank" }
        require(keyVersion > 0) { "keyVersion must be positive" }
        return "SV1|${purpose.aadTag}|$fileId|v$keyVersion".toByteArray(StandardCharsets.UTF_8)
    }

    private class CountingOutputStream(
        private val delegate: OutputStream
    ) : OutputStream() {
        var bytesWritten: Long = 0L
            private set

        override fun write(b: Int) {
            delegate.write(b)
            bytesWritten++
        }

        override fun write(b: ByteArray, off: Int, len: Int) {
            delegate.write(b, off, len)
            bytesWritten += len
        }

        override fun flush() {
            delegate.flush()
        }

        override fun close() {
            delegate.flush()
            // Intentionally do not close caller's underlying stream unless caller owns it;
            // wait: Tink calls close() on its wrapping stream, which calls close() here.
            // Caller can still read bytesWritten after encryptStream returns, and close() flushes safely.
        }
    }

    private object CryptoExceptionProxy {
        fun wrap(msg: String, cause: Throwable): IntegrityCheckFailedException =
            IntegrityCheckFailedException(cause)
    }

    companion object {
        const val DEFAULT_IO_BUFFER_BYTES = 64 * 1024
    }
}
