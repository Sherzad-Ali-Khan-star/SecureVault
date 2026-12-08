package com.securevault.domain.repository

import com.securevault.core.crypto.HardwareBackingTier
import com.securevault.core.crypto.LockoutState
import com.securevault.core.crypto.SecretBytes
import com.securevault.core.crypto.SecretChars
import com.securevault.core.crypto.VaultKeyHeader
import com.securevault.core.crypto.VaultMasterKey
import com.securevault.domain.model.DeviceSecurityPosture
import com.securevault.domain.model.VaultFolder
import com.securevault.domain.model.VaultItem
import com.securevault.domain.model.VaultSecuritySettings
import com.securevault.domain.model.VaultStats
import kotlinx.coroutines.flow.Flow
import javax.crypto.Cipher

interface KeyHeaderRepository {
    suspend fun isVaultInitialized(): Boolean
    suspend fun loadHeader(): VaultKeyHeader?
    suspend fun saveHeader(header: VaultKeyHeader)
    suspend fun deleteAllVaultDataForWipe()
}

interface LockoutRepository {
    suspend fun getLockoutState(): LockoutState
    suspend fun saveLockoutState(state: LockoutState)
    fun currentElapsedRealtimeMs(): Long
    fun currentEpochMs(): Long
    fun currentBootCount(): Int
}

interface VaultDatabaseLifecycle {
    suspend fun openWithKey(dbKey: SecretBytes)
    fun closeAndWipe()
}

interface SecuritySettingsRepository {
    fun observeSettings(): Flow<VaultSecuritySettings>
    suspend fun getSettings(): VaultSecuritySettings
    suspend fun updateSettings(transform: (VaultSecuritySettings) -> VaultSecuritySettings)
}

interface VaultFileRepository {
    fun observeActiveItems(folderId: String?): Flow<List<VaultItem>>
    fun observeTrashedItems(): Flow<List<VaultItem>>
    fun observeFolders(parentId: String?): Flow<List<VaultFolder>>
    fun observeStats(): Flow<VaultStats>
    suspend fun getAllActiveItemsForSearch(): List<VaultItem>
    suspend fun getItemById(id: String): VaultItem?
    suspend fun createFolder(parentId: String?, name: String): VaultFolder
    suspend fun deleteFolder(folderId: String)
    suspend fun moveItem(itemId: String, targetFolderId: String?)
    suspend fun renameItem(itemId: String, newName: String)
    suspend fun moveToTrash(itemId: String)
    suspend fun restoreFromTrash(itemId: String)
    suspend fun permanentlyDeleteItem(itemId: String)
    suspend fun purgeExpiredTrash(retentionDays: Int)
}

interface BiometricKeystoreGateway {
    fun isStrongBiometricAvailable(): Boolean
    fun prepareEnrollmentCipher(): Pair<HardwareBackingTier, Cipher>
    fun prepareUnlockCipher(iv: ByteArray): Cipher
    fun clearBiometricKey()
}

interface DeviceIntegrityRepository {
    suspend fun assessDeviceSecurityPosture(): DeviceSecurityPosture
}
