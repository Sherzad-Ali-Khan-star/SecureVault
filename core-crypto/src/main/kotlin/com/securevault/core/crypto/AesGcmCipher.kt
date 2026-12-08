package com.securevault.core.crypto

import java.security.GeneralSecurityException
import java.security.SecureRandom
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher
import javax.crypto.Mac
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

/**
 * Authenticated AES-256-GCM cipher for small payloads (wrapped keys, metadata, DB records, thumbnails).
 *
 * Wire format: `[version: 1 byte (0x01)] || [iv: 12 bytes] || [ciphertext + 16-byte GCM tag]`
 */
class AesGcmCipher(
    private val secureRandom: SecureRandom = SecureRandom()
) {
    fun encrypt(
        key: SecretBytes,
        plaintext: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        require(key.size == KEY_SIZE_BYTES) { "AES-256-GCM requires a 32-byte key" }
        val iv = ByteArray(IV_SIZE_BYTES).also(secureRandom::nextBytes)
        val cipher = Cipher.getInstance(TRANSFORMATION)
        val ciphertext = key.useRaw { rawKey ->
            val keySpec = SecretKeySpec(rawKey, "AES")
            cipher.init(Cipher.ENCRYPT_MODE, keySpec, GCMParameterSpec(TAG_SIZE_BITS, iv))
            if (associatedData.isNotEmpty()) {
                cipher.updateAAD(associatedData)
            }
            cipher.doFinal(plaintext)
        }
        val out = ByteArray(1 + IV_SIZE_BYTES + ciphertext.size)
        out[0] = FORMAT_VERSION
        System.arraycopy(iv, 0, out, 1, IV_SIZE_BYTES)
        System.arraycopy(ciphertext, 0, out, 1 + IV_SIZE_BYTES, ciphertext.size)
        return out
    }

    fun decrypt(
        key: SecretBytes,
        sealed: ByteArray,
        associatedData: ByteArray
    ): ByteArray {
        require(key.size == KEY_SIZE_BYTES) { "AES-256-GCM requires a 32-byte key" }
        val minLength = 1 + IV_SIZE_BYTES + TAG_SIZE_BYTES
        if (sealed.size < minLength) {
            throw IntegrityCheckFailedException()
        }
        if (sealed[0] != FORMAT_VERSION) {
            throw MalformedEnvelopeException("Unsupported AES-GCM envelope version")
        }

        val iv = sealed.copyOfRange(1, 1 + IV_SIZE_BYTES)
        val ciphertextOffset = 1 + IV_SIZE_BYTES
        val ciphertextLength = sealed.size - ciphertextOffset

        return try {
            val cipher = Cipher.getInstance(TRANSFORMATION)
            key.useRaw { rawKey ->
                val keySpec = SecretKeySpec(rawKey, "AES")
                cipher.init(Cipher.DECRYPT_MODE, keySpec, GCMParameterSpec(TAG_SIZE_BITS, iv))
                if (associatedData.isNotEmpty()) {
                    cipher.updateAAD(associatedData)
                }
                cipher.doFinal(sealed, ciphertextOffset, ciphertextLength)
            }
        } catch (e: AEADBadTagException) {
            throw IntegrityCheckFailedException(e)
        } catch (e: GeneralSecurityException) {
            throw IntegrityCheckFailedException(e)
        }
    }

    companion object {
        private const val TRANSFORMATION = "AES/GCM/NoPadding"
        private const val FORMAT_VERSION: Byte = 1
        const val KEY_SIZE_BYTES = 32
        const val IV_SIZE_BYTES = 12
        const val TAG_SIZE_BYTES = 16
        private const val TAG_SIZE_BITS = TAG_SIZE_BYTES * 8
    }
}

/**
 * RFC 5869 HKDF-SHA256 for domain-separated subkey derivation (e.g., SQLCipher DB key from VMK).
 */
object HkdfSha256 {
    private const val HASH_LEN = 32
    private const val HMAC_ALG = "HmacSHA256"

    fun deriveKey(
        ikm: SecretBytes,
        salt: ByteArray,
        info: ByteArray,
        lengthBytes: Int = 32
    ): SecretBytes {
        require(lengthBytes in 1..(255 * HASH_LEN)) { "Invalid HKDF output length" }
        val effectiveSalt = if (salt.isEmpty()) ByteArray(HASH_LEN) else salt
        val prk = extract(effectiveSalt, ikm)
        return try {
            expand(prk, info, lengthBytes)
        } finally {
            SecureMemory.wipe(prk)
        }
    }

    private fun extract(salt: ByteArray, ikm: SecretBytes): ByteArray {
        val mac = Mac.getInstance(HMAC_ALG)
        mac.init(SecretKeySpec(salt, HMAC_ALG))
        return ikm.useRaw { raw -> mac.doFinal(raw) }
    }

    private fun expand(prk: ByteArray, info: ByteArray, lengthBytes: Int): SecretBytes {
        val mac = Mac.getInstance(HMAC_ALG)
        mac.init(SecretKeySpec(prk, HMAC_ALG))

        val okm = ByteArray(lengthBytes)
        var t = ByteArray(0)
        var offset = 0
        var counter = 1

        try {
            while (offset < lengthBytes) {
                mac.reset()
                if (t.isNotEmpty()) {
                    mac.update(t)
                }
                if (info.isNotEmpty()) {
                    mac.update(info)
                }
                mac.update(counter.toByte())
                SecureMemory.wipe(t)
                t = mac.doFinal()

                val toCopy = minOf(t.size, lengthBytes - offset)
                System.arraycopy(t, 0, okm, offset, toCopy)
                offset += toCopy
                counter++
            }
            return SecretBytes.adopt(okm)
        } finally {
            SecureMemory.wipe(t)
        }
    }
}
