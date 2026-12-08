package com.securevault.data.repository

import android.content.Context
import android.os.SystemClock
import android.provider.Settings
import androidx.biometric.BiometricManager
import com.securevault.core.crypto.AndroidKeyStoreManager
import com.securevault.core.crypto.HardwareBackingTier
import com.securevault.core.crypto.LockoutState
import com.securevault.core.crypto.LockoutStateCodec
import com.securevault.core.crypto.MacProvider
import com.securevault.core.crypto.VaultKeyHeader
import com.securevault.data.storage.VaultBlobStorage
import com.securevault.domain.model.VaultSecuritySettings
import com.securevault.domain.repository.BiometricKeystoreGateway
import com.securevault.domain.repository.KeyHeaderRepository
import com.securevault.domain.repository.LockoutRepository
import com.securevault.domain.repository.SecuritySettingsRepository
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import javax.crypto.Cipher
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class KeyHeaderRepositoryImpl @Inject constructor(
    private val blobStorage: VaultBlobStorage
) : KeyHeaderRepository {

    private val headerFile get() = blobStorage.metaFile("vault_header.bin")

    override suspend fun isVaultInitialized(): Boolean = withContext(Dispatchers.IO) {
        headerFile.exists() && headerFile.length() > 0L
    }

    override suspend fun loadHeader(): VaultKeyHeader? = withContext(Dispatchers.IO) {
        if (!headerFile.exists()) return@withContext null
        VaultKeyHeader.deserialize(headerFile.readBytes())
    }

    override suspend fun saveHeader(header: VaultKeyHeader) = withContext(Dispatchers.IO) {
        blobStorage.writeAtomic(headerFile, header.serialize())
    }

    override suspend fun deleteAllVaultDataForWipe() = withContext(Dispatchers.IO) {
        blobStorage.wipeEntireVaultStorage()
    }
}

@Singleton
class TamperResistantLockoutRepository @Inject constructor(
    @ApplicationContext private val context: Context,
    private val blobStorage: VaultBlobStorage,
    private val codec: LockoutStateCodec
) : LockoutRepository {

    private val lockoutFile get() = blobStorage.metaFile("lockout_state.bin")

    override suspend fun getLockoutState(): LockoutState = withContext(Dispatchers.IO) {
        if (!lockoutFile.exists()) {
            return@withContext LockoutState(
                lastBootCount = currentBootCount(),
                lastObservedElapsedMs = currentElapsedRealtimeMs()
            )
        }
        val bytes = lockoutFile.readBytes()
        codec.decodeAndVerify(bytes, currentElapsedRealtimeMs(), currentBootCount())
    }

    override suspend fun saveLockoutState(state: LockoutState) = withContext(Dispatchers.IO) {
        blobStorage.writeAtomic(lockoutFile, codec.encode(state))
    }

    override fun currentElapsedRealtimeMs(): Long = SystemClock.elapsedRealtime()

    override fun currentEpochMs(): Long = System.currentTimeMillis()

    override fun currentBootCount(): Int =
        runCatching {
            Settings.Global.getInt(context.contentResolver, Settings.Global.BOOT_COUNT, 1)
        }.getOrDefault(1)
}

/**
 * Persists vault security settings in an HMAC-SHA256 authenticated binary file under
 * `noBackupFilesDir`, avoiding [SharedPreferences] completely.
 */
@Singleton
class SecuritySettingsRepositoryImpl @Inject constructor(
    private val blobStorage: VaultBlobStorage,
    private val macProvider: MacProvider
) : SecuritySettingsRepository {

    private val settingsFile get() = blobStorage.metaFile("security_settings.bin")
    private val stateFlow = MutableStateFlow(loadOrDefault())

    override fun observeSettings(): Flow<VaultSecuritySettings> = stateFlow.asStateFlow()

    override suspend fun getSettings(): VaultSecuritySettings = withContext(Dispatchers.IO) {
        loadOrDefault().also { stateFlow.value = it }
    }

    override suspend fun updateSettings(
        transform: (VaultSecuritySettings) -> VaultSecuritySettings
    ) = withContext(Dispatchers.IO) {
        val next = transform(loadOrDefault())
        persist(next)
        stateFlow.value = next
    }

    private fun loadOrDefault(): VaultSecuritySettings {
        if (!settingsFile.exists()) return VaultSecuritySettings()
        val raw = runCatching { settingsFile.readBytes() }.getOrNull() ?: return VaultSecuritySettings()
        if (raw.size <= 32) return VaultSecuritySettings()
        val payload = raw.copyOfRange(0, raw.size - 32)
        val tag = raw.copyOfRange(raw.size - 32, raw.size)
        if (!macProvider.verifyHmacSha256(payload, tag)) {
            // Fail closed to strictest security settings if tampered
            return VaultSecuritySettings(
                autoLockDelaySeconds = 0,
                idleTimeoutSeconds = 60,
                biometricEnabled = false
            )
        }
        return runCatching {
            val input = DataInputStream(ByteArrayInputStream(payload))
            val version = input.readByte()
            if (version != 1.toByte()) return VaultSecuritySettings()
            VaultSecuritySettings(
                autoLockDelaySeconds = input.readInt().coerceIn(0, 300),
                idleTimeoutSeconds = input.readInt().coerceIn(30, 1800),
                biometricEnabled = input.readBoolean(),
                biometricMaxAgeHours = input.readInt().coerceIn(1, 168),
                autoWipeThreshold = input.readInt().coerceIn(0, 30),
                trashRetentionDays = input.readInt().coerceIn(1, 365)
            )
        }.getOrDefault(VaultSecuritySettings())
    }

    private fun persist(settings: VaultSecuritySettings) {
        val baos = ByteArrayOutputStream(48)
        DataOutputStream(baos).use { out ->
            out.writeByte(1)
            out.writeInt(settings.autoLockDelaySeconds)
            out.writeInt(settings.idleTimeoutSeconds)
            out.writeBoolean(settings.biometricEnabled)
            out.writeInt(settings.biometricMaxAgeHours)
            out.writeInt(settings.autoWipeThreshold)
            out.writeInt(settings.trashRetentionDays)
        }
        val payload = baos.toByteArray()
        val tag = macProvider.computeHmacSha256(payload)
        blobStorage.writeAtomic(settingsFile, payload + tag)
    }
}

@Singleton
class AndroidBiometricKeystoreGateway @Inject constructor(
    @ApplicationContext private val context: Context,
    private val keyStoreManager: AndroidKeyStoreManager
) : BiometricKeystoreGateway {

    override fun isStrongBiometricAvailable(): Boolean {
        val manager = BiometricManager.from(context)
        return manager.canAuthenticate(BiometricManager.Authenticators.BIOMETRIC_STRONG) ==
            BiometricManager.BIOMETRIC_SUCCESS
    }

    override fun prepareEnrollmentCipher(): Pair<HardwareBackingTier, Cipher> {
        val tier = keyStoreManager.generateOrResetBiometricKey()
        val cipher = keyStoreManager.createBiometricEncryptCipher()
        return tier to cipher
    }

    override fun prepareUnlockCipher(iv: ByteArray): Cipher =
        keyStoreManager.createBiometricDecryptCipher(iv)

    override fun clearBiometricKey() {
        keyStoreManager.deleteBiometricKey()
    }
}
