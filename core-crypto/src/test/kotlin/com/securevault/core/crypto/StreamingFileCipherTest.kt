package com.securevault.core.crypto

import com.google.common.truth.Truth.assertThat
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.channels.SeekableByteChannel
import java.security.SecureRandom

class StreamingFileCipherTest {

    private val cipher = StreamingFileCipher()
    private val random = SecureRandom()

    @Test
    fun `multi-chunk 1MB streaming encrypts and decrypts cleanly`() {
        // 2.5 MiB spans 3 x 1 MiB Tink segments
        val plaintext = ByteArray(2_621_440).also(random::nextBytes)
        val fdk = FileDataKey.generate(random)
        val fileId = "550e8400-e29b-41d4-a716-446655440000"

        fdk.use {
            val encryptedOut = ByteArrayOutputStream()
            val written = cipher.encryptStream(
                fdk = fdk,
                fileId = fileId,
                keyVersion = 1,
                purpose = StreamPurpose.FILE_BLOB,
                plaintextInput = ByteArrayInputStream(plaintext),
                ciphertextOutput = encryptedOut
            )
            val ciphertext = encryptedOut.toByteArray()
            assertThat(written).isEqualTo(ciphertext.size.toLong())
            assertThat(ciphertext).isNotEqualTo(plaintext)

            val decryptedOut = ByteArrayOutputStream()
            val decryptedBytes = cipher.decryptStream(
                fdk = fdk,
                fileId = fileId,
                keyVersion = 1,
                purpose = StreamPurpose.FILE_BLOB,
                ciphertextInput = ByteArrayInputStream(ciphertext),
                plaintextOutput = decryptedOut
            )
            assertThat(decryptedBytes).isEqualTo(plaintext.size.toLong())
            assertThat(decryptedOut.toByteArray()).isEqualTo(plaintext)
        }
    }

    @Test
    fun `tampered ciphertext byte is rejected`() {
        val plaintext = ByteArray(1_200_000).also(random::nextBytes)
        val fdk = FileDataKey.generate(random)
        val fileId = "file-tamper-1"

        fdk.use {
            val ciphertext = cipher.encryptBytes(fdk, fileId, 1, StreamPurpose.FILE_BLOB, plaintext)

            // Flip bit near end of segment 1
            val tampered = ciphertext.copyOf()
            val idx = tampered.size / 2
            tampered[idx] = (tampered[idx].toInt() xor 0x01).toByte()

            assertThrows(IntegrityCheckFailedException::class.java) {
                cipher.decryptBytes(fdk, fileId, 1, StreamPurpose.FILE_BLOB, tampered)
            }
        }
    }

    @Test
    fun `wrong file data key is rejected`() {
        val plaintext = "Confidential Vault Document".encodeToByteArray()
        val fdkCorrect = FileDataKey.generate(random)
        val fdkWrong = FileDataKey.generate(random)

        try {
            val ct = cipher.encryptBytes(fdkCorrect, "file-1", 1, StreamPurpose.FILE_BLOB, plaintext)
            assertThrows(IntegrityCheckFailedException::class.java) {
                cipher.decryptBytes(fdkWrong, "file-1", 1, StreamPurpose.FILE_BLOB, ct)
            }
        } finally {
            fdkCorrect.close()
            fdkWrong.close()
        }
    }

    @Test
    fun `truncated ciphertext stream is rejected`() {
        val plaintext = ByteArray(1_500_000).also(random::nextBytes)
        val fdk = FileDataKey.generate(random)

        fdk.use {
            val ct = cipher.encryptBytes(fdk, "file-trunc", 1, StreamPurpose.FILE_BLOB, plaintext)
            // Cut off final segment/tag (last 100 bytes)
            val truncatedAtEnd = ct.copyOfRange(0, ct.size - 100)
            assertThrows(IntegrityCheckFailedException::class.java) {
                cipher.decryptBytes(fdk, "file-trunc", 1, StreamPurpose.FILE_BLOB, truncatedAtEnd)
            }

            // Cut off second segment completely (truncate at exact segment boundary after header + seg0)
            val truncatedAtBoundary = ct.copyOfRange(0, 40 + 1_048_576)
            assertThrows(IntegrityCheckFailedException::class.java) {
                cipher.decryptBytes(fdk, "file-trunc", 1, StreamPurpose.FILE_BLOB, truncatedAtBoundary)
            }
        }
    }

    @Test
    fun `chunk reordering is detected and rejected`() {
        // Use THUMBNAIL purpose (64 KiB segments) with >3 segments so segments 1 and 2 are both full 64 KiB chunks
        val segmentSize = StreamPurpose.THUMBNAIL.segmentSizeBytes
        val plaintext = ByteArray(segmentSize * 3 + 1024).also(random::nextBytes)
        val fdk = FileDataKey.generate(random)

        fdk.use {
            val ct = cipher.encryptBytes(fdk, "file-reorder", 1, StreamPurpose.THUMBNAIL, plaintext)
            // In Tink AesGcmHkdfStreaming with offset=0, segment 0 ends at segmentSize,
            // segment 1 is [segmentSize, 2 * segmentSize), segment 2 is [2 * segmentSize, 3 * segmentSize)
            val seg1Start = segmentSize
            val seg2Start = segmentSize * 2
            val seg3Start = segmentSize * 3
            assertThat(ct.size).isGreaterThan(seg3Start)

            val reordered = ct.copyOf()
            val seg1 = ct.copyOfRange(seg1Start, seg2Start)
            val seg2 = ct.copyOfRange(seg2Start, seg3Start)
            System.arraycopy(seg2, 0, reordered, seg1Start, segmentSize)
            System.arraycopy(seg1, 0, reordered, seg2Start, segmentSize)

            assertThrows(IntegrityCheckFailedException::class.java) {
                cipher.decryptBytes(fdk, "file-reorder", 1, StreamPurpose.THUMBNAIL, reordered)
            }
        }
    }

    @Test
    fun `swapping ciphertext between files or purposes fails AAD authentication`() {
        val plaintext = ByteArray(4096).also(random::nextBytes)
        val fdk = FileDataKey.generate(random)

        fdk.use {
            val ct = cipher.encryptBytes(fdk, "file-A", 1, StreamPurpose.FILE_BLOB, plaintext)

            // Swapped to file-B
            assertThrows(IntegrityCheckFailedException::class.java) {
                cipher.decryptBytes(fdk, "file-B", 1, StreamPurpose.FILE_BLOB, ct)
            }

            // Swapped keyVersion
            assertThrows(IntegrityCheckFailedException::class.java) {
                cipher.decryptBytes(fdk, "file-A", 2, StreamPurpose.FILE_BLOB, ct)
            }

            // Swapped StreamPurpose
            assertThrows(IntegrityCheckFailedException::class.java) {
                cipher.decryptBytes(fdk, "file-A", 1, StreamPurpose.TEMP_VIEW, ct)
            }
        }
    }

    @Test
    fun `seekable decrypting channel supports random access video reads`() {
        val plaintext = ByteArray(2_200_000).also(random::nextBytes)
        val fdk = FileDataKey.generate(random)
        val fileId = "video-file-1"

        fdk.use {
            val ct = cipher.encryptBytes(fdk, fileId, 1, StreamPurpose.FILE_BLOB, plaintext)
            val inMemoryChannel = InMemorySeekableByteChannel(ct)

            cipher.openSeekableDecryptingChannel(
                fdk = fdk,
                fileId = fileId,
                keyVersion = 1,
                purpose = StreamPurpose.FILE_BLOB,
                ciphertextChannel = inMemoryChannel
            ).use { decChannel ->
                // Seek across chunk boundary to offset 1_500_000 and read 1024 bytes
                val targetOffset = 1_500_000
                decChannel.position(targetOffset.toLong())
                val buf = ByteBuffer.allocate(1024)
                while (buf.hasRemaining()) {
                    val read = decChannel.read(buf)
                    if (read == -1) break
                }
                assertThat(buf.array()).isEqualTo(
                    plaintext.copyOfRange(targetOffset, targetOffset + 1024)
                )
            }
        }
    }

    private class InMemorySeekableByteChannel(
        private val data: ByteArray
    ) : SeekableByteChannel {
        private var pos = 0L
        private var open = true

        override fun read(dst: ByteBuffer): Int {
            if (!open) throw IllegalStateException("Closed")
            if (pos >= data.size) return -1
            val remaining = (data.size - pos).toInt()
            val toRead = minOf(dst.remaining(), remaining)
            dst.put(data, pos.toInt(), toRead)
            pos += toRead
            return toRead
        }

        override fun write(src: ByteBuffer): Int = throw UnsupportedOperationException()
        override fun position(): Long = pos
        override fun position(newPosition: Long): SeekableByteChannel {
            pos = newPosition
            return this
        }
        override fun size(): Long = data.size.toLong()
        override fun truncate(size: Long): SeekableByteChannel = throw UnsupportedOperationException()
        override fun isOpen(): Boolean = open
        override fun close() { open = false }
    }
}
