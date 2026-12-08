package com.securevault.core.crypto

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

enum class HardwareBackingTier {
    STRONGBOX,
    TEE
}

interface MacProvider {
    fun computeHmacSha256(data: ByteArray): ByteArray
    fun verifyHmacSha256(data: ByteArray, expectedMac: ByteArray): Boolean
}

/**
 * Manages hardware-backed Android Keystore keys with StrongBox preference and TEE fallback.
 */
class AndroidKeyStoreManager(
    private val context: Context
) : MacProvider {

    private val keyStore: KeyStore by lazy {
        KeyStore.getInstance(ANDROID_KEYSTORE).apply { load(null) }
    }

    fun hasStrongBoxFeature(): Boolean =
        Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

    /**
     * Generates (or replaces) the AES-256-GCM Keystore key used to wrap the VMK for biometric unlock.
     * Enforces:
     * - User authentication required per operation (BIOMETRIC_STRONG)
     * - Invalidated if any new biometric is enrolled
     * - StrongBox backing when supported, falling back cleanly to TEE
     */
    fun generateOrResetBiometricKey(): HardwareBackingTier {
        deleteBiometricKey()
        return if (hasStrongBoxFeature()) {
            try {
                generateBiometricAesKey(useStrongBox = true)
                HardwareBackingTier.STRONGBOX
            } catch (_: StrongBoxUnavailableException) {
                generateBiometricAesKey(useStrongBox = false)
                HardwareBackingTier.TEE
            } catch (_: ProviderException) {
                generateBiometricAesKey(useStrongBox = false)
                HardwareBackingTier.TEE
            }
        } else {
            generateBiometricAesKey(useStrongBox = false)
            HardwareBackingTier.TEE
        }
    }

    fun deleteBiometricKey() {
        if (keyStore.containsAlias(BIOMETRIC_KEY_ALIAS)) {
            keyStore.deleteEntry(BIOMETRIC_KEY_ALIAS)
        }
    }

    fun hasBiometricKey(): Boolean = keyStore.containsAlias(BIOMETRIC_KEY_ALIAS)

    /**
     * Creates an uninitialized-auth [Cipher] for `BiometricPrompt.CryptoObject` during enrollment.
     */
    fun createBiometricEncryptCipher(): Cipher {
        val key = getBiometricSecretKey() ?: throw KeystoreInvalidatedException()
        return try {
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.ENCRYPT_MODE, key)
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            deleteBiometricKey()
            throw KeystoreInvalidatedException(e)
        } catch (e: GeneralSecurityException) {
            throw KeystoreUnavailableException(e)
        }
    }

    /**
     * Creates a decrypt [Cipher] initialized with [iv] for `BiometricPrompt.CryptoObject` during unlock.
     */
    fun createBiometricDecryptCipher(iv: ByteArray): Cipher {
        val key = getBiometricSecretKey() ?: throw KeystoreInvalidatedException()
        return try {
            Cipher.getInstance(AES_GCM_TRANSFORMATION).apply {
                init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, iv))
            }
        } catch (e: KeyPermanentlyInvalidatedException) {
            deleteBiometricKey()
            throw KeystoreInvalidatedException(e)
        } catch (e: GeneralSecurityException) {
            throw KeystoreUnavailableException(e)
        }
    }

    override fun computeHmacSha256(data: ByteArray): ByteArray {
        val key = getOrCreateLockoutHmacKey()
        val mac = Mac.getInstance(KeyProperties.KEY_ALGORITHM_HMAC_SHA256)
        mac.init(key)
        return mac.doFinal(data)
    }

    override fun verifyHmacSha256(data: ByteArray, expectedMac: ByteArray): Boolean {
        val actual = computeHmacSha256(data)
        return SecureMemory.constantTimeEquals(actual, expectedMac)
    }

    private fun getBiometricSecretKey(): SecretKey? {
        return try {
            keyStore.getKey(BIOMETRIC_KEY_ALIAS, null) as? SecretKey
        } catch (e: KeyPermanentlyInvalidatedException) {
            deleteBiometricKey()
            throw KeystoreInvalidatedException(e)
        }
    }

    private fun generateBiometricAesKey(useStrongBox: Boolean) {
        val builder = KeyGenParameterSpec.Builder(
            BIOMETRIC_KEY_ALIAS,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
            .setKeySize(256)
            .setRandomizedEncryptionRequired(true)
            .setUserAuthenticationRequired(true)
            .setInvalidatedByBiometricEnrollment(true)

        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
            builder.setUserAuthenticationParameters(
                0,
                KeyProperties.AUTH_BIOMETRIC_STRONG
            )
        } else {
            @Suppress("DEPRECATION")
            builder.setUserAuthenticationValidityDurationSeconds(-1)
        }

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, ANDROID_KEYSTORE)
        keyGenerator.init(builder.build())
        keyGenerator.generateKey()
    }

    private fun getOrCreateLockoutHmacKey(): SecretKey {
        val existing = keyStore.getKey(LOCKOUT_HMAC_ALIAS, null) as? SecretKey
        if (existing != null) return existing

        return if (hasStrongBoxFeature()) {
            try {
                generateLockoutHmacKey(useStrongBox = true)
            } catch (_: StrongBoxUnavailableException) {
                generateLockoutHmacKey(useStrongBox = false)
            } catch (_: ProviderException) {
                generateLockoutHmacKey(useStrongBox = false)
            }
        } else {
            generateLockoutHmacKey(useStrongBox = false)
        }
    }

    private fun generateLockoutHmacKey(useStrongBox: Boolean): SecretKey {
        val builder = KeyGenParameterSpec.Builder(
            LOCKOUT_HMAC_ALIAS,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY
        )
            .setDigests(KeyProperties.DIGEST_SHA256)
            .setUserAuthenticationRequired(false)

        if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            builder.setIsStrongBoxBacked(true)
        }

        val keyGenerator = KeyGenerator.getInstance(
            KeyProperties.KEY_ALGORITHM_HMAC_SHA256,
            ANDROID_KEYSTORE
        )
        keyGenerator.init(builder.build())
        return keyGenerator.generateKey()
    }

    companion object {
        private const val ANDROID_KEYSTORE = "AndroidKeyStore"
        private const val AES_GCM_TRANSFORMATION = "AES/GCM/NoPadding"
        private const val BIOMETRIC_KEY_ALIAS = "securevault_vmk_biometric_v1"
        private const val LOCKOUT_HMAC_ALIAS = "securevault_lockout_hmac_v1"
    }
}
