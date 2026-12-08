package com.securevault.core.crypto

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.CodingErrorAction
import java.nio.charset.StandardCharsets
import java.util.Arrays
import java.util.concurrent.atomic.AtomicBoolean

/**
 * Memory-hygiene helpers for cryptographic keys, passphrases, and constant-time comparisons.
 *
 * Security trade-off: JVM garbage collection can still relocate objects on the heap prior to
 * collection, so zeroing `ByteArray`/`CharArray` is best-effort defense-in-depth rather than a
 * hardware guarantee. Avoiding immutable `String` instances for secrets eliminates interning and
 * prolonged heap retention.
 */
object SecureMemory {

    fun wipe(bytes: ByteArray?) {
        if (bytes != null) {
            Arrays.fill(bytes, 0.toByte())
        }
    }

    fun wipe(chars: CharArray?) {
        if (chars != null) {
            Arrays.fill(chars, '\u0000')
        }
    }

    /**
     * Constant-time byte array comparison without early exit on byte differences.
     * Note: still returns false immediately if lengths differ (lengths of MACs/salts/keys are public).
     */
    fun constantTimeEquals(a: ByteArray, b: ByteArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].toInt() xor b[i].toInt())
        }
        return diff == 0
    }

    /**
     * Constant-time character array comparison for normalized fixed-format tokens (e.g. recovery keys).
     */
    fun constantTimeEquals(a: CharArray, b: CharArray): Boolean {
        if (a.size != b.size) return false
        var diff = 0
        for (i in a.indices) {
            diff = diff or (a[i].code xor b[i].code)
        }
        return diff == 0
    }
}

/**
 * Zeroizable wrapper around sensitive byte material (keys, derived keys, DB passphrases).
 */
class SecretBytes private constructor(
    private val data: ByteArray
) : AutoCloseable {

    private val destroyed = AtomicBoolean(false)

    val size: Int
        get() {
            ensureActive()
            return data.size
        }

    val isDestroyed: Boolean
        get() = destroyed.get()

    /**
     * Executes [block] with direct access to the underlying byte array while ensuring the caller
     * does not retain references after [block] returns.
     */
    inline fun <R> useRaw(block: (ByteArray) -> R): R {
        val raw = unsafeExpose()
        return block(raw)
    }

    @PublishedApi
    internal fun unsafeExpose(): ByteArray {
        ensureActive()
        return data
    }

    fun copyIntoNewSecret(): SecretBytes {
        ensureActive()
        return adopt(data.copyOf())
    }

    override fun close() {
        if (destroyed.compareAndSet(false, true)) {
            SecureMemory.wipe(data)
        }
    }

    private fun ensureActive() {
        if (destroyed.get()) {
            throw KeyDestroyedException()
        }
    }

    override fun toString(): String = "SecretBytes(REDACTED)"

    override fun equals(other: Any?): Boolean = this === other

    override fun hashCode(): Int = System.identityHashCode(this)

    companion object {
        /**
         * Adopts ownership of [bytes] directly without making an extra copy.
         * Callers must not hold or mutate [bytes] afterward.
         */
        fun adopt(bytes: ByteArray): SecretBytes = SecretBytes(bytes)

        /**
         * Copies [bytes] into a fresh SecretBytes instance and wipes [bytes] when [wipeSource] is true.
         */
        fun copyFrom(bytes: ByteArray, wipeSource: Boolean = true): SecretBytes {
            val copy = bytes.copyOf()
            if (wipeSource) {
                SecureMemory.wipe(bytes)
            }
            return SecretBytes(copy)
        }
    }
}

/**
 * Zeroizable wrapper around character-based secrets (Master Password, Recovery Key, Backup Passphrase).
 * Never converts contents into a JVM [String].
 */
class SecretChars private constructor(
    private val chars: CharArray
) : AutoCloseable {

    private val destroyed = AtomicBoolean(false)

    val length: Int
        get() {
            ensureActive()
            return chars.size
        }

    val isDestroyed: Boolean
        get() = destroyed.get()

    inline fun <R> useChars(block: (CharArray) -> R): R {
        return block(unsafeExpose())
    }

    /**
     * Encodes the character sequence as UTF-8 into a wipeable [SecretBytes] buffer without creating
     * any intermediate [String].
     */
    fun toUtf8SecretBytes(): SecretBytes {
        ensureActive()
        val encoder = StandardCharsets.UTF_8.newEncoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
        val charBuffer = CharBuffer.wrap(chars)
        val byteBuffer: ByteBuffer = encoder.encode(charBuffer)
        val out = ByteArray(byteBuffer.remaining())
        byteBuffer.get(out)
        if (byteBuffer.hasArray()) {
            SecureMemory.wipe(byteBuffer.array())
        }
        return SecretBytes.adopt(out)
    }

    fun copyIntoNewSecret(): SecretChars {
        ensureActive()
        return adopt(chars.copyOf())
    }

    @PublishedApi
    internal fun unsafeExpose(): CharArray {
        ensureActive()
        return chars
    }

    override fun close() {
        if (destroyed.compareAndSet(false, true)) {
            SecureMemory.wipe(chars)
        }
    }

    private fun ensureActive() {
        if (destroyed.get()) {
            throw KeyDestroyedException()
        }
    }

    override fun toString(): String = "SecretChars(REDACTED)"

    override fun equals(other: Any?): Boolean = this === other

    override fun hashCode(): Int = System.identityHashCode(this)

    companion object {
        fun adopt(chars: CharArray): SecretChars = SecretChars(chars)

        fun copyFrom(chars: CharArray, wipeSource: Boolean = true): SecretChars {
            val copy = chars.copyOf()
            if (wipeSource) {
                SecureMemory.wipe(chars)
            }
            return SecretChars(copy)
        }
    }
}
