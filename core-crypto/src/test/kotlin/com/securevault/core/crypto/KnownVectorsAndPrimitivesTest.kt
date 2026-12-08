package com.securevault.core.crypto

import com.google.common.truth.Truth.assertThat
import org.junit.Assert.assertThrows
import org.junit.Test
import java.nio.charset.StandardCharsets

class KnownVectorsAndPrimitivesTest {

    private val kdfEngine = DefaultKeyDerivationEngine()
    private val aesGcmCipher = AesGcmCipher()

    @Test
    fun `pbkdf2 hmac sha256 matches known test vectors`() {
        val salt = "salt".toByteArray(StandardCharsets.US_ASCII)
        SecretChars.copyFrom("password".toCharArray()).use { secret ->
            val params1 = KdfParams.forKnownVector(
                algorithm = KdfAlgorithm.PBKDF2_HMAC_SHA256,
                salt = salt,
                memoryKiB = 0,
                iterations = 1,
                parallelism = 1,
                outputLengthBytes = 32
            )
            kdfEngine.deriveKey(secret, params1).use { dk ->
                dk.useRaw { bytes ->
                    assertThat(bytes.toHex())
                        .isEqualTo("120fb6cffcf8b32c43e7225256c4f837a86548c92ccc35480805987cb70be17b")
                }
            }

            val params4096 = KdfParams.forKnownVector(
                algorithm = KdfAlgorithm.PBKDF2_HMAC_SHA256,
                salt = salt,
                memoryKiB = 0,
                iterations = 4096,
                parallelism = 1,
                outputLengthBytes = 32
            )
            kdfEngine.deriveKey(secret, params4096).use { dk ->
                dk.useRaw { bytes ->
                    assertThat(bytes.toHex())
                        .isEqualTo("c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a")
                }
            }
        }
    }

    @Test
    fun `hkdf sha256 matches RFC 5869 test case 1`() {
        val ikm = "0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b0b".hexToBytes()
        val salt = "000102030405060708090a0b0c".hexToBytes()
        val info = "f0f1f2f3f4f5f6f7f8f9".hexToBytes()

        SecretBytes.adopt(ikm).use { secretIkm ->
            HkdfSha256.deriveKey(secretIkm, salt, info, 42).use { okm ->
                okm.useRaw { raw ->
                    assertThat(raw.toHex()).isEqualTo(
                        "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865"
                    )
                }
            }
        }
    }

    @Test
    fun `aes 256 gcm decrypts known vector and rejects tampered aad or tag`() {
        val key = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f".hexToBytes()
        val iv = "000102030405060708090a0b".hexToBytes()
        val aad = "feedfacedeadbeeffeedfacedeadbeefabaddad2".hexToBytes()
        val expectedPlaintext = "d9313225f88406e5a55909c5aff5269a".hexToBytes()
        val ct = "9e33e43e3d61c4fe28189e4e1e1c5ef7".hexToBytes()
        val tag = "ebdc8c3af6412e5a7262f870c900316d".hexToBytes()

        val sealed = byteArrayOf(1) + iv + ct + tag
        SecretBytes.adopt(key).use { secretKey ->
            val decrypted = aesGcmCipher.decrypt(secretKey, sealed, aad)
            assertThat(decrypted).isEqualTo(expectedPlaintext)

            // Wrong AAD must fail authentication
            assertThrows(IntegrityCheckFailedException::class.java) {
                aesGcmCipher.decrypt(secretKey, sealed, aad.copyOf().apply { this[0] = 0 })
            }

            // Flip 1 bit in GCM tag must fail authentication
            val tamperedTag = sealed.copyOf().apply { this[lastIndex] = (this[lastIndex].toInt() xor 1).toByte() }
            assertThrows(IntegrityCheckFailedException::class.java) {
                aesGcmCipher.decrypt(secretKey, tamperedTag, aad)
            }
        }
    }

    @Test
    fun `argon2id is deterministic and sensitive to salt and params`() {
        val saltA = ByteArray(16) { 0x11 }
        val saltB = ByteArray(16) { 0x22 }

        SecretChars.copyFrom("Correct-Horse-Battery-Staple-99".toCharArray()).use { secret ->
            val p1 = KdfParams.forKnownVector(KdfAlgorithm.ARGON2_ID, saltA, 16_384, 2, 1)
            val p2 = KdfParams.forKnownVector(KdfAlgorithm.ARGON2_ID, saltB, 16_384, 2, 1)

            val dk1a = kdfEngine.deriveKey(secret, p1)
            val dk1b = kdfEngine.deriveKey(secret, p1)
            val dk2 = kdfEngine.deriveKey(secret, p2)

            try {
                dk1a.useRaw { a ->
                    dk1b.useRaw { b ->
                        dk2.useRaw { c ->
                            assertThat(a).isEqualTo(b)
                            assertThat(a).isNotEqualTo(c)
                        }
                    }
                }
            } finally {
                dk1a.close()
                dk1b.close()
                dk2.close()
            }
        }
    }

    @Test
    fun `kdf params serialization enforces security floors`() {
        val valid = KdfParams.argon2idDefault(ByteArray(16) { 0x5A })
        val decoded = KdfParams.deserialize(valid.serialize())
        assertThat(decoded).isEqualTo(valid)

        assertThrows(IllegalArgumentException::class.java) {
            KdfParams.pbkdf2Fallback(ByteArray(16), iterations = 100_000)
        }
        assertThrows(IllegalArgumentException::class.java) {
            KdfParams.argon2idDefault(ByteArray(8))
        }
    }

    @Test
    fun `secret wrappers wipe backing arrays on close and throw if reused`() {
        val rawBytes = byteArrayOf(1, 2, 3, 4, 5, 6, 7, 8)
        val secretBytes = SecretBytes.adopt(rawBytes)
        secretBytes.close()

        assertThat(secretBytes.isDestroyed).isTrue()
        assertThat(rawBytes.all { it == 0.toByte() }).isTrue()
        assertThrows(KeyDestroyedException::class.java) {
            secretBytes.useRaw { }
        }

        val rawChars = charArrayOf('s', 'e', 'c', 'r', 'e', 't', '1', '2', '3', '4')
        val secretChars = SecretChars.adopt(rawChars)
        secretChars.close()

        assertThat(secretChars.isDestroyed).isTrue()
        assertThat(rawChars.all { it == '\u0000' }).isTrue()
        assertThrows(KeyDestroyedException::class.java) {
            secretChars.useChars { }
        }
    }

    @Test
    fun `constant time equals behaves accurately`() {
        val a = byteArrayOf(10, 20, 30, 40)
        val b = byteArrayOf(10, 20, 30, 40)
        val c = byteArrayOf(10, 20, 31, 40)
        val d = byteArrayOf(10, 20, 30)

        assertThat(SecureMemory.constantTimeEquals(a, b)).isTrue()
        assertThat(SecureMemory.constantTimeEquals(a, c)).isFalse()
        assertThat(SecureMemory.constantTimeEquals(a, d)).isFalse()
    }

    private fun ByteArray.toHex(): String = joinToString("") { "%02x".format(it) }

    private fun String.hexToBytes(): ByteArray {
        require(length % 2 == 0)
        return ByteArray(length / 2) { i ->
            substring(i * 2, i * 2 + 2).toInt(16).toByte()
        }
    }
}
