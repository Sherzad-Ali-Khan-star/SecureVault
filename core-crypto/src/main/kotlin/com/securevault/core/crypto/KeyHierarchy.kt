package com.securevault.core.crypto

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.nio.charset.StandardCharsets
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.UUID
import javax.crypto.AEADBadTagException
import javax.crypto.Cipher

/**
 * 256-bit Vault Master Key. Held in memory strictly while the vault is unlocked.
 */
class VaultMasterKey private constructor(
    private val secret: SecretBytes
) : AutoCloseable {

    val isDestroyed: Boolean
        get() = secret.isDestroyed

    internal fun <R> useKeyBytes(block: (SecretBytes) -> R): R = block(secret)

    override fun close() {
        secret.close()
    }

    override fun toString(): String = "VaultMasterKey(REDACTED)"

    companion object {
        const val KEY_BYTES = 32

        fun generate(secureRandom: SecureRandom = SecureRandom()): VaultMasterKey {
            val bytes = ByteArray(KEY_BYTES).also(secureRandom::nextBytes)
            return VaultMasterKey(SecretBytes.adopt(bytes))
        }

        internal fun adopt(secret: SecretBytes): VaultMasterKey {
            require(secret.size == KEY_BYTES) { "VMK must be 32 bytes" }
            return VaultMasterKey(secret)
        }
    }
}

/**
 * Unique 256-bit per-file Data Key wrapped by the VMK.
 */
class FileDataKey private constructor(
    private val secret: SecretBytes
) : AutoCloseable {

    val isDestroyed: Boolean
        get() = secret.isDestroyed

    internal fun <R> useKeyBytes(block: (SecretBytes) -> R): R = block(secret)

    override fun close() {
        secret.close()
    }

    override fun toString(): String = "FileDataKey(REDACTED)"

    companion object {
        const val KEY_BYTES = 32

        fun generate(secureRandom: SecureRandom = SecureRandom()): FileDataKey {
            val bytes = ByteArray(KEY_BYTES).also(secureRandom::nextBytes)
            return FileDataKey(SecretBytes.adopt(bytes))
        }

        internal fun adopt(secret: SecretBytes): FileDataKey {
            require(secret.size == KEY_BYTES) { "FDK must be 32 bytes" }
            return FileDataKey(secret)
        }
    }
}

enum class WrapSlotType(val wireId: Byte) {
    PASSWORD(1),
    RECOVERY(2),
    BIOMETRIC_KEYSTORE(3);

    companion object {
        fun fromWireId(id: Byte): WrapSlotType =
            entries.firstOrNull { it.wireId == id }
                ?: throw MalformedEnvelopeException("Unknown wrap slot type")
    }
}

/**
 * Single wrapped copy of the VMK under one authentication factor.
 */
class WrappedKeyEnvelope(
    val slotType: WrapSlotType,
    val kdfParams: KdfParams?,
    private val ivBytes: ByteArray?,
    private val sealedBytes: ByteArray
) {
    val iv: ByteArray?
        get() = ivBytes?.copyOf()

    val sealedPayload: ByteArray
        get() = sealedBytes.copyOf()

    fun serialize(): ByteArray {
        val baos = ByteArrayOutputStream(128)
        DataOutputStream(baos).use { out ->
            out.writeByte(slotType.wireId.toInt())
            val kdfBytes = kdfParams?.serialize()
            if (kdfBytes != null) {
                out.writeBoolean(true)
                out.writeInt(kdfBytes.size)
                out.write(kdfBytes)
            } else {
                out.writeBoolean(false)
            }
            if (ivBytes != null) {
                out.writeBoolean(true)
                out.writeInt(ivBytes.size)
                out.write(ivBytes)
            } else {
                out.writeBoolean(false)
            }
            out.writeInt(sealedBytes.size)
            out.write(sealedBytes)
        }
        return baos.toByteArray()
    }

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is WrappedKeyEnvelope) return false
        return slotType == other.slotType &&
            kdfParams == other.kdfParams &&
            ((ivBytes == null && other.ivBytes == null) ||
                (ivBytes != null && other.ivBytes != null && ivBytes.contentEquals(other.ivBytes))) &&
            sealedBytes.contentEquals(other.sealedBytes)
    }

    override fun hashCode(): Int {
        var result = slotType.hashCode()
        result = 31 * result + (kdfParams?.hashCode() ?: 0)
        result = 31 * result + (ivBytes?.contentHashCode() ?: 0)
        result = 31 * result + sealedBytes.contentHashCode()
        return result
    }

    companion object {
        internal fun readFrom(input: DataInputStream): WrappedKeyEnvelope {
            val slotType = WrapSlotType.fromWireId(input.readByte())
            val hasKdf = input.readBoolean()
            val kdfParams = if (hasKdf) {
                val len = input.readInt()
                if (len !in 1..512) throw MalformedEnvelopeException("Invalid KDF block size")
                val buf = ByteArray(len)
                input.readFully(buf)
                KdfParams.deserialize(buf)
            } else {
                null
            }
            val hasIv = input.readBoolean()
            val iv = if (hasIv) {
                val len = input.readInt()
                if (len !in 12..32) throw MalformedEnvelopeException("Invalid IV length")
                ByteArray(len).also(input::readFully)
            } else {
                null
            }
            val payloadLen = input.readInt()
            if (payloadLen !in 16..1024) throw MalformedEnvelopeException("Invalid wrapped key payload size")
            val payload = ByteArray(payloadLen).also(input::readFully)
            return WrappedKeyEnvelope(slotType, kdfParams, iv, payload)
        }
    }
}

/**
 * Authenticated header storing the wrapped VMK slots. Never contains plaintext key material.
 */
data class VaultKeyHeader(
    val formatVersion: Int = CURRENT_FORMAT_VERSION,
    val vaultId: String,
    val keyEpoch: Int,
    val passwordSlot: WrappedKeyEnvelope,
    val recoverySlot: WrappedKeyEnvelope,
    val biometricSlot: WrappedKeyEnvelope? = null
) {
    fun serialize(): ByteArray {
        val baos = ByteArrayOutputStream(512)
        DataOutputStream(baos).use { out ->
            out.write(MAGIC)
            out.writeInt(formatVersion)
            val idBytes = vaultId.toByteArray(StandardCharsets.UTF_8)
            out.writeInt(idBytes.size)
            out.write(idBytes)
            out.writeInt(keyEpoch)

            val pwdBytes = passwordSlot.serialize()
            out.writeInt(pwdBytes.size)
            out.write(pwdBytes)

            val recBytes = recoverySlot.serialize()
            out.writeInt(recBytes.size)
            out.write(recBytes)

            if (biometricSlot != null) {
                out.writeBoolean(true)
                val bioBytes = biometricSlot.serialize()
                out.writeInt(bioBytes.size)
                out.write(bioBytes)
            } else {
                out.writeBoolean(false)
            }
        }
        return baos.toByteArray()
    }

    companion object {
        const val CURRENT_FORMAT_VERSION = 1
        private val MAGIC = byteArrayOf('S'.code.toByte(), 'V'.code.toByte(), 'K'.code.toByte(), 'H'.code.toByte())

        fun deserialize(bytes: ByteArray): VaultKeyHeader {
            if (bytes.size < 20) throw MalformedEnvelopeException("Vault header too short")
            val input = DataInputStream(ByteArrayInputStream(bytes))
            val magic = ByteArray(4)
            input.readFully(magic)
            if (!magic.contentEquals(MAGIC)) {
                throw MalformedEnvelopeException("Invalid vault header magic")
            }
            val version = input.readInt()
            if (version != CURRENT_FORMAT_VERSION) {
                throw MalformedEnvelopeException("Unsupported vault header version")
            }
            val idLen = input.readInt()
            if (idLen !in 1..128) throw MalformedEnvelopeException("Invalid vault ID length")
            val idBytes = ByteArray(idLen).also(input::readFully)
            val vaultId = String(idBytes, StandardCharsets.UTF_8)
            val keyEpoch = input.readInt()

            val pwdLen = input.readInt()
            if (pwdLen !in 16..2048) throw MalformedEnvelopeException("Invalid password slot size")
            val pwdSlot = WrappedKeyEnvelope.readFrom(DataInputStream(ByteArrayInputStream(ByteArray(pwdLen).also(input::readFully))))

            val recLen = input.readInt()
            if (recLen !in 16..2048) throw MalformedEnvelopeException("Invalid recovery slot size")
            val recSlot = WrappedKeyEnvelope.readFrom(DataInputStream(ByteArrayInputStream(ByteArray(recLen).also(input::readFully))))

            val hasBio = input.readBoolean()
            val bioSlot = if (hasBio) {
                val bioLen = input.readInt()
                if (bioLen !in 16..2048) throw MalformedEnvelopeException("Invalid biometric slot size")
                WrappedKeyEnvelope.readFrom(DataInputStream(ByteArrayInputStream(ByteArray(bioLen).also(input::readFully))))
            } else {
                null
            }

            return VaultKeyHeader(
                formatVersion = version,
                vaultId = vaultId,
                keyEpoch = keyEpoch,
                passwordSlot = pwdSlot,
                recoverySlot = recSlot,
                biometricSlot = bioSlot
            )
        }
    }
}

/**
 * Coordinates the envelope encryption key hierarchy:
 * - Master Password / Recovery Key -> Argon2id (or PBKDF2 fallback) -> wraps VMK
 * - Biometric Keystore Cipher -> wraps VMK
 * - VMK -> wraps per-file FDKs & derives SQLCipher database key via HKDF
 */
class KeyHierarchyManager(
    private val kdfEngine: KeyDerivationEngine = DefaultKeyDerivationEngine(),
    private val aesGcmCipher: AesGcmCipher = AesGcmCipher(),
    private val secureRandom: SecureRandom = SecureRandom()
) {

    fun createNewVault(
        masterPassword: SecretChars,
        recoveryKey: SecretChars
    ): Pair<VaultKeyHeader, VaultMasterKey> {
        val vaultId = UUID.randomUUID().toString()
        val vmk = VaultMasterKey.generate(secureRandom)
        return try {
            val passwordSlot = wrapVmkWithSecret(
                vmk = vmk,
                secret = masterPassword,
                slotType = WrapSlotType.PASSWORD,
                vaultId = vaultId
            )
            val recoverySlot = wrapVmkWithSecret(
                vmk = vmk,
                secret = recoveryKey,
                slotType = WrapSlotType.RECOVERY,
                vaultId = vaultId
            )
            val header = VaultKeyHeader(
                vaultId = vaultId,
                keyEpoch = 1,
                passwordSlot = passwordSlot,
                recoverySlot = recoverySlot,
                biometricSlot = null
            )
            header to vmk
        } catch (t: Throwable) {
            vmk.close()
            throw t
        }
    }

    fun unlockWithPassword(
        header: VaultKeyHeader,
        masterPassword: SecretChars
    ): VaultMasterKey {
        return unwrapVmkWithSecret(
            envelope = header.passwordSlot,
            secret = masterPassword,
            expectedSlot = WrapSlotType.PASSWORD,
            vaultId = header.vaultId
        )
    }

    fun unlockWithRecoveryKey(
        header: VaultKeyHeader,
        recoveryKey: SecretChars
    ): VaultMasterKey {
        return unwrapVmkWithSecret(
            envelope = header.recoverySlot,
            secret = recoveryKey,
            expectedSlot = WrapSlotType.RECOVERY,
            vaultId = header.vaultId
        )
    }

    /**
     * Rotates the Master Password by re-wrapping ONLY the VMK's password slot.
     * Vault files and per-file FDKs are not re-encrypted.
     */
    fun rotatePassword(
        header: VaultKeyHeader,
        unlockedVmk: VaultMasterKey,
        newMasterPassword: SecretChars
    ): VaultKeyHeader {
        val newPasswordSlot = wrapVmkWithSecret(
            vmk = unlockedVmk,
            secret = newMasterPassword,
            slotType = WrapSlotType.PASSWORD,
            vaultId = header.vaultId
        )
        return header.copy(
            keyEpoch = header.keyEpoch + 1,
            passwordSlot = newPasswordSlot
        )
    }

    /**
     * Rotates the Recovery Key by re-wrapping ONLY the VMK's recovery slot.
     */
    fun rotateRecoveryKey(
        header: VaultKeyHeader,
        unlockedVmk: VaultMasterKey,
        newRecoveryKey: SecretChars
    ): VaultKeyHeader {
        val newRecoverySlot = wrapVmkWithSecret(
            vmk = unlockedVmk,
            secret = newRecoveryKey,
            slotType = WrapSlotType.RECOVERY,
            vaultId = header.vaultId
        )
        return header.copy(
            keyEpoch = header.keyEpoch + 1,
            recoverySlot = newRecoverySlot
        )
    }

    /**
     * Wraps the VMK using an already-authenticated Android Keystore AES-256-GCM Cipher
     * obtained via BiometricPrompt.CryptoObject.
     */
    fun enableBiometricSlot(
        header: VaultKeyHeader,
        unlockedVmk: VaultMasterKey,
        authenticatedEncryptCipher: Cipher
    ): VaultKeyHeader {
        val aad = slotAad(WrapSlotType.BIOMETRIC_KEYSTORE, header.vaultId)
        val iv = authenticatedEncryptCipher.iv
            ?: throw IllegalStateException("Keystore encrypt cipher missing generated IV")
        val sealedVmk = unlockedVmk.useKeyBytes { vmkBytes ->
            vmkBytes.useRaw { rawVmk ->
                authenticatedEncryptCipher.updateAAD(aad)
                authenticatedEncryptCipher.doFinal(rawVmk)
            }
        }
        val bioEnvelope = WrappedKeyEnvelope(
            slotType = WrapSlotType.BIOMETRIC_KEYSTORE,
            kdfParams = null,
            ivBytes = iv,
            sealedBytes = sealedVmk
        )
        return header.copy(biometricSlot = bioEnvelope)
    }

    fun disableBiometricSlot(header: VaultKeyHeader): VaultKeyHeader =
        header.copy(biometricSlot = null)

    /**
     * Unwraps the VMK using a BiometricPrompt-authenticated Android Keystore Cipher.
     */
    fun unlockWithBiometric(
        header: VaultKeyHeader,
        authenticatedDecryptCipher: Cipher
    ): VaultMasterKey {
        val bioSlot = header.biometricSlot
            ?: throw MalformedEnvelopeException("Biometric unlock is not configured")
        if (bioSlot.slotType != WrapSlotType.BIOMETRIC_KEYSTORE) {
            throw MalformedEnvelopeException("Invalid biometric slot type")
        }
        val aad = slotAad(WrapSlotType.BIOMETRIC_KEYSTORE, header.vaultId)
        return try {
            val rawVmk = authenticatedDecryptCipher.let { cipher ->
                cipher.updateAAD(aad)
                cipher.doFinal(bioSlot.sealedPayload)
            }
            VaultMasterKey.adopt(SecretBytes.adopt(rawVmk))
        } catch (e: AEADBadTagException) {
            throw IntegrityCheckFailedException(e)
        } catch (e: GeneralSecurityException) {
            throw IntegrityCheckFailedException(e)
        }
    }

    fun generateFileDataKey(): FileDataKey = FileDataKey.generate(secureRandom)

    fun wrapFileDataKey(
        vmk: VaultMasterKey,
        fileId: String,
        keyVersion: Int,
        fdk: FileDataKey
    ): ByteArray {
        val aad = fileKeyAad(fileId, keyVersion)
        return vmk.useKeyBytes { vmkBytes ->
            fdk.useKeyBytes { fdkBytes ->
                fdkBytes.useRaw { rawFdk ->
                    aesGcmCipher.encrypt(vmkBytes, rawFdk, aad)
                }
            }
        }
    }

    fun unwrapFileDataKey(
        vmk: VaultMasterKey,
        fileId: String,
        keyVersion: Int,
        wrappedFdk: ByteArray
    ): FileDataKey {
        val aad = fileKeyAad(fileId, keyVersion)
        val rawFdk = vmk.useKeyBytes { vmkBytes ->
            aesGcmCipher.decrypt(vmkBytes, wrappedFdk, aad)
        }
        return FileDataKey.adopt(SecretBytes.adopt(rawFdk))
    }

    /**
     * Derives the 256-bit SQLCipher Room database key using HKDF-SHA256 with domain separation.
     */
    fun deriveSqlCipherKey(vmk: VaultMasterKey, vaultId: String): SecretBytes {
        val salt = "SecureVault|DBSalt|v1|$vaultId".toByteArray(StandardCharsets.UTF_8)
        val info = "SecureVault|SQLCipher|v1".toByteArray(StandardCharsets.UTF_8)
        return vmk.useKeyBytes { vmkBytes ->
            HkdfSha256.deriveKey(vmkBytes, salt, info, 32)
        }
    }

    /**
     * Derives an in-memory subkey for encrypting transient search index or thumbnail caches.
     */
    fun deriveEphemeralCacheKey(vmk: VaultMasterKey, vaultId: String): SecretBytes {
        val salt = "SecureVault|CacheSalt|v1|$vaultId".toByteArray(StandardCharsets.UTF_8)
        val info = "SecureVault|EphemeralCache|v1".toByteArray(StandardCharsets.UTF_8)
        return vmk.useKeyBytes { vmkBytes ->
            HkdfSha256.deriveKey(vmkBytes, salt, info, 32)
        }
    }

    private fun wrapVmkWithSecret(
        vmk: VaultMasterKey,
        secret: SecretChars,
        slotType: WrapSlotType,
        vaultId: String
    ): WrappedKeyEnvelope {
        val (kdfParams, derivedKey) = kdfEngine.deriveNewKeyWithFallback(secret)
        return derivedKey.use { wrappingKey ->
            val aad = slotAad(slotType, vaultId)
            val sealed = vmk.useKeyBytes { vmkBytes ->
                vmkBytes.useRaw { rawVmk ->
                    aesGcmCipher.encrypt(wrappingKey, rawVmk, aad)
                }
            }
            WrappedKeyEnvelope(
                slotType = slotType,
                kdfParams = kdfParams,
                ivBytes = null, // IV is inside AesGcmCipher envelope
                sealedBytes = sealed
            )
        }
    }

    private fun unwrapVmkWithSecret(
        envelope: WrappedKeyEnvelope,
        secret: SecretChars,
        expectedSlot: WrapSlotType,
        vaultId: String
    ): VaultMasterKey {
        if (envelope.slotType != expectedSlot) {
            throw MalformedEnvelopeException("Slot type mismatch")
        }
        val kdfParams = envelope.kdfParams
            ?: throw MalformedEnvelopeException("Missing KDF parameters in wrap slot")
        val derivedKey = kdfEngine.deriveKey(secret, kdfParams)
        return derivedKey.use { wrappingKey ->
            val aad = slotAad(expectedSlot, vaultId)
            val rawVmk = try {
                aesGcmCipher.decrypt(wrappingKey, envelope.sealedPayload, aad)
            } catch (_: IntegrityCheckFailedException) {
                throw InvalidPassphraseException()
            }
            VaultMasterKey.adopt(SecretBytes.adopt(rawVmk))
        }
    }

    private fun slotAad(slotType: WrapSlotType, vaultId: String): ByteArray =
        "SV1|SLOT|${slotType.name}|$vaultId".toByteArray(StandardCharsets.UTF_8)

    private fun fileKeyAad(fileId: String, keyVersion: Int): ByteArray {
        require(fileId.isNotBlank()) { "fileId must not be blank" }
        require(keyVersion > 0) { "keyVersion must be positive" }
        return "SV1|FDK|$fileId|v$keyVersion".toByteArray(StandardCharsets.UTF_8)
    }
}
