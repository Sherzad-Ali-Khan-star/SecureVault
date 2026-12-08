package com.securevault.core.crypto

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.security.SecureRandom
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.PBEKeySpec
import org.bouncycastle.crypto.generators.Argon2BytesGenerator
import org.bouncycastle.crypto.params.Argon2Parameters

enum class KdfAlgorithm(val wireId: Byte) {
    ARGON2_ID(1),
    PBKDF2_HMAC_SHA256(2);

    companion object {
        fun fromWireId(id: Byte): KdfAlgorithm =
            entries.firstOrNull { it.wireId == id }
                ?: throw UnsupportedKdfParametersException("Unknown KDF algorithm id")
    }
}

/**
 * Self-contained KDF configuration persisted alongside wrapped key envelopes.
 */
class KdfParams private constructor(
    val algorithm: KdfAlgorithm,
    private val saltBytes: ByteArray,
    val memoryKiB: Int,
    val iterations: Int,
    val parallelism: Int,
    val outputLengthBytes: Int
) {
    val salt: ByteArray
        get() = saltBytes.copyOf()

    fun serialize(): ByteArray {
        val baos = ByteArrayOutputStream(36)
        DataOutputStream(baos).use { out ->
            out.writeByte(WIRE_VERSION.toInt())
            out.writeByte(algorithm.wireId.toInt())
            out.writeByte(saltBytes.size)
            out.write(saltBytes)
            out.writeInt(memoryKiB)
            out.writeInt(iterations)
            out.writeInt(parallelism)
            out.writeInt(outputLengthBytes)
        }
        return baos.toByteArray()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is KdfParams) return false
        return algorithm == other.algorithm &&
            saltBytes.contentEquals(other.saltBytes) &&
            memoryKiB == other.memoryKiB &&
            iterations == other.iterations &&
            parallelism == other.parallelism &&
            outputLengthBytes == other.outputLengthBytes
    }

    override fun hashCode(): Int {
        var result = algorithm.hashCode()
        result = 31 * result + saltBytes.contentHashCode()
        result = 31 * result + memoryKiB
        result = 31 * result + iterations
        result = 31 * result + parallelism
        result = 31 * result + outputLengthBytes
        return result
    }

    companion object {
        private const val WIRE_VERSION: Byte = 1
        const val REQUIRED_SALT_BYTES = 16
        const val KEY_LENGTH_BYTES = 32

        const val DEFAULT_ARGON2_MEMORY_KIB = 65_536 // 64 MiB
        const val DEFAULT_ARGON2_ITERATIONS = 3
        const val DEFAULT_ARGON2_PARALLELISM = 1

        const val MIN_ARGON2_MEMORY_KIB = 32_768 // 32 MiB floor
        const val MIN_ARGON2_ITERATIONS = 2
        const val MIN_PBKDF2_ITERATIONS = 600_000

        fun generateSalt(random: SecureRandom = SecureRandom()): ByteArray =
            ByteArray(REQUIRED_SALT_BYTES).also(random::nextBytes)

        fun argon2idDefault(
            salt: ByteArray = generateSalt(),
            memoryKiB: Int = DEFAULT_ARGON2_MEMORY_KIB,
            iterations: Int = DEFAULT_ARGON2_ITERATIONS,
            parallelism: Int = DEFAULT_ARGON2_PARALLELISM
        ): KdfParams {
            require(salt.size == REQUIRED_SALT_BYTES) { "Salt must be $REQUIRED_SALT_BYTES bytes" }
            require(memoryKiB >= MIN_ARGON2_MEMORY_KIB) { "Argon2 memory below security floor" }
            require(iterations >= MIN_ARGON2_ITERATIONS) { "Argon2 iterations below security floor" }
            require(parallelism in 1..16) { "Argon2 parallelism out of bounds" }
            return KdfParams(
                algorithm = KdfAlgorithm.ARGON2_ID,
                saltBytes = salt.copyOf(),
                memoryKiB = memoryKiB,
                iterations = iterations,
                parallelism = parallelism,
                outputLengthBytes = KEY_LENGTH_BYTES
            )
        }

        fun pbkdf2Fallback(
            salt: ByteArray = generateSalt(),
            iterations: Int = MIN_PBKDF2_ITERATIONS
        ): KdfParams {
            require(salt.size == REQUIRED_SALT_BYTES) { "Salt must be $REQUIRED_SALT_BYTES bytes" }
            require(iterations >= MIN_PBKDF2_ITERATIONS) { "PBKDF2 iterations below 600,000 floor" }
            return KdfParams(
                algorithm = KdfAlgorithm.PBKDF2_HMAC_SHA256,
                saltBytes = salt.copyOf(),
                memoryKiB = 0,
                iterations = iterations,
                parallelism = 1,
                outputLengthBytes = KEY_LENGTH_BYTES
            )
        }

        /**
         * Test-only factory allowing RFC 9106 / RFC 6070 known-answer vectors with small params.
         */
        internal fun forKnownVector(
            algorithm: KdfAlgorithm,
            salt: ByteArray,
            memoryKiB: Int,
            iterations: Int,
            parallelism: Int,
            outputLengthBytes: Int = KEY_LENGTH_BYTES
        ): KdfParams = KdfParams(
            algorithm = algorithm,
            saltBytes = salt.copyOf(),
            memoryKiB = memoryKiB,
            iterations = iterations,
            parallelism = parallelism,
            outputLengthBytes = outputLengthBytes
        )

        fun deserialize(bytes: ByteArray): KdfParams {
            if (bytes.size < 20) {
                throw MalformedEnvelopeException("KDF header too short")
            }
            val input = DataInputStream(ByteArrayInputStream(bytes))
            val version = input.readByte()
            if (version != WIRE_VERSION) {
                throw UnsupportedKdfParametersException("Unsupported KDF header version")
            }
            val algorithm = KdfAlgorithm.fromWireId(input.readByte())
            val saltLen = input.readUnsignedByte()
            if (saltLen != REQUIRED_SALT_BYTES) {
                throw UnsupportedKdfParametersException("Invalid salt length")
            }
            val salt = ByteArray(saltLen)
            input.readFully(salt)
            val memoryKiB = input.readInt()
            val iterations = input.readInt()
            val parallelism = input.readInt()
            val outputLength = input.readInt()
            if (outputLength != KEY_LENGTH_BYTES) {
                throw UnsupportedKdfParametersException("Invalid derived key length")
            }

            return when (algorithm) {
                KdfAlgorithm.ARGON2_ID -> argon2idDefault(salt, memoryKiB, iterations, parallelism)
                KdfAlgorithm.PBKDF2_HMAC_SHA256 -> pbkdf2Fallback(salt, iterations)
            }
        }
    }
}

interface KeyDerivationEngine {
    /**
     * Derives a key strictly according to [params]. Never downgrades parameters.
     */
    fun deriveKey(secret: SecretChars, params: KdfParams): SecretBytes

    /**
     * Derives a key for new vault creation: attempts Argon2id first, falling back to
     * PBKDF2-HMAC-SHA256 (600,000 iterations) only if Argon2 fails to initialize on device.
     */
    fun deriveNewKeyWithFallback(secret: SecretChars): Pair<KdfParams, SecretBytes>
}

class DefaultKeyDerivationEngine(
    private val secureRandom: SecureRandom = SecureRandom()
) : KeyDerivationEngine {

    override fun deriveKey(secret: SecretChars, params: KdfParams): SecretBytes {
        return when (params.algorithm) {
            KdfAlgorithm.ARGON2_ID -> deriveArgon2id(secret, params)
            KdfAlgorithm.PBKDF2_HMAC_SHA256 -> derivePbkdf2(secret, params)
        }
    }

    override fun deriveNewKeyWithFallback(secret: SecretChars): Pair<KdfParams, SecretBytes> {
        val salt = KdfParams.generateSalt(secureRandom)
        val argonParams = KdfParams.argon2idDefault(salt)
        return try {
            val key = deriveArgon2id(secret, argonParams)
            argonParams to key
        } catch (_: OutOfMemoryError) {
            val pbkdf2Params = KdfParams.pbkdf2Fallback(salt)
            pbkdf2Params to derivePbkdf2(secret, pbkdf2Params)
        } catch (_: LinkageError) {
            val pbkdf2Params = KdfParams.pbkdf2Fallback(salt)
            pbkdf2Params to derivePbkdf2(secret, pbkdf2Params)
        }
    }

    internal fun deriveArgon2idRaw(passwordBytes: ByteArray, params: KdfParams): ByteArray {
        val output = ByteArray(params.outputLengthBytes)
        val argon2Params = Argon2Parameters.Builder(Argon2Parameters.ARGON2_id)
            .withVersion(Argon2Parameters.ARGON2_VERSION_13)
            .withMemoryAsKB(params.memoryKiB)
            .withIterations(params.iterations)
            .withParallelism(params.parallelism)
            .withSalt(params.salt)
            .build()
        val generator = Argon2BytesGenerator()
        generator.init(argon2Params)
        generator.generateBytes(passwordBytes, output)
        return output
    }

    private fun deriveArgon2id(secret: SecretChars, params: KdfParams): SecretBytes {
        val passwordBytes = secret.toUtf8SecretBytes()
        return passwordBytes.use { secretBytes ->
            secretBytes.useRaw { rawPassword ->
                val derived = deriveArgon2idRaw(rawPassword, params)
                SecretBytes.adopt(derived)
            }
        }
    }

    private fun derivePbkdf2(secret: SecretChars, params: KdfParams): SecretBytes {
        val factory = SecretKeyFactory.getInstance("PBKDF2WithHmacSHA256")
        return secret.useChars { chars ->
            val spec = PBEKeySpec(
                chars,
                params.salt,
                params.iterations,
                params.outputLengthBytes * 8
            )
            try {
                val encoded = factory.generateSecret(spec).encoded
                SecretBytes.adopt(encoded)
            } finally {
                spec.clearPassword()
            }
        }
    }
}
