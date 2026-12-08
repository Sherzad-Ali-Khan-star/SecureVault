package com.securevault.domain.session

import com.securevault.core.crypto.FileDataKey
import com.securevault.core.crypto.KeyHierarchyManager
import com.securevault.core.crypto.SecretBytes
import com.securevault.core.crypto.VaultMasterKey
import com.securevault.domain.model.VaultItem
import com.securevault.domain.repository.VaultDatabaseLifecycle
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import java.util.Collections
import javax.inject.Inject
import javax.inject.Singleton

sealed interface VaultSessionState {
    data object Uninitialized : VaultSessionState
    data object Locked : VaultSessionState
    data class Unlocked(
        val vaultId: String,
        val unlockedAtElapsedMs: Long,
        val unlockedViaBiometric: Boolean
    ) : VaultSessionState
}

/**
 * Coordinates the live unlocked cryptographic session in memory.
 *
 * Security invariants:
 * - Only one [VaultMasterKey] lives here while unlocked.
 * - Locking synchronously closes/zeroes the VMK, closes SQLCipher DB, wipes all in-memory
 *   decrypted thumbnails, search index entries, and registered transient caches.
 */
@Singleton
class VaultSessionManager @Inject constructor(
    private val keyHierarchyManager: KeyHierarchyManager,
    private val databaseLifecycle: VaultDatabaseLifecycle
) {
    private val lock = Any()
    private var activeVmk: VaultMasterKey? = null
    private var activeVaultId: String? = null

    private val inMemorySearchIndex = mutableListOf<VaultItem>()
    private val inMemoryThumbnailCache = Collections.synchronizedMap(LinkedHashMap<String, ByteArray>(32, 0.75f, true))
    private val transientCleanupHooks = Collections.synchronizedList(mutableListOf<() -> Unit>())

    private val _sessionState = MutableStateFlow<VaultSessionState>(VaultSessionState.Locked)
    val sessionState: StateFlow<VaultSessionState> = _sessionState.asStateFlow()

    fun setUninitialized() {
        lockVault()
        _sessionState.value = VaultSessionState.Uninitialized
    }

    fun setLocked() {
        lockVault()
        _sessionState.value = VaultSessionState.Locked
    }

    suspend fun openSession(
        vaultId: String,
        vmk: VaultMasterKey,
        unlockedAtElapsedMs: Long,
        unlockedViaBiometric: Boolean
    ) {
        val dbKey: SecretBytes = keyHierarchyManager.deriveSqlCipherKey(vmk, vaultId)
        try {
            databaseLifecycle.openWithKey(dbKey)
        } finally {
            dbKey.close()
        }

        synchronized(lock) {
            activeVmk?.close()
            activeVmk = vmk
            activeVaultId = vaultId
        }
        _sessionState.value = VaultSessionState.Unlocked(
            vaultId = vaultId,
            unlockedAtElapsedMs = unlockedAtElapsedMs,
            unlockedViaBiometric = unlockedViaBiometric
        )
    }

    fun <R> withUnlockedVmk(block: (vaultId: String, vmk: VaultMasterKey) -> R): R {
        synchronized(lock) {
            val vmk = activeVmk ?: throw IllegalStateException("Vault is locked")
            val vaultId = activeVaultId ?: throw IllegalStateException("Vault is locked")
            return block(vaultId, vmk)
        }
    }

    fun unwrapFileDataKey(item: VaultItem): FileDataKey {
        return withUnlockedVmk { _, vmk ->
            keyHierarchyManager.unwrapFileDataKey(
                vmk = vmk,
                fileId = item.id,
                keyVersion = item.keyVersion,
                wrappedFdk = item.wrappedFdk
            )
        }
    }

    fun updateSearchIndex(items: List<VaultItem>) {
        synchronized(inMemorySearchIndex) {
            inMemorySearchIndex.clear()
            inMemorySearchIndex.addAll(items)
        }
    }

    fun searchInMemory(query: String): List<VaultItem> {
        val normalized = query.trim().lowercase()
        if (normalized.isEmpty()) return emptyList()
        synchronized(inMemorySearchIndex) {
            return inMemorySearchIndex.filter { item ->
                !item.isTrashed && item.displayName.lowercase().contains(normalized)
            }
        }
    }

    fun putThumbnailCache(itemId: String, decryptedBytes: ByteArray) {
        synchronized(inMemoryThumbnailCache) {
            if (inMemoryThumbnailCache.size >= MAX_THUMB_CACHE_ENTRIES) {
                val oldestKey = inMemoryThumbnailCache.entries.firstOrNull()?.key
                if (oldestKey != null) {
                    inMemoryThumbnailCache.remove(oldestKey)?.fill(0)
                }
            }
            inMemoryThumbnailCache[itemId] = decryptedBytes
        }
    }

    fun getThumbnailCache(itemId: String): ByteArray? =
        synchronized(inMemoryThumbnailCache) { inMemoryThumbnailCache[itemId] }

    fun registerCleanupHook(hook: () -> Unit) {
        transientCleanupHooks.add(hook)
    }

    fun lockVault() {
        synchronized(lock) {
            activeVmk?.close()
            activeVmk = null
            activeVaultId = null
        }
        synchronized(inMemorySearchIndex) {
            inMemorySearchIndex.clear()
        }
        synchronized(inMemoryThumbnailCache) {
            inMemoryThumbnailCache.values.forEach { it.fill(0) }
            inMemoryThumbnailCache.clear()
        }
        synchronized(transientCleanupHooks) {
            transientCleanupHooks.forEach { runCatching { it() } }
        }
        databaseLifecycle.closeAndWipe()
        if (_sessionState.value is VaultSessionState.Unlocked) {
            _sessionState.value = VaultSessionState.Locked
        }
    }

    companion object {
        private const val MAX_THUMB_CACHE_ENTRIES = 64
    }
}
