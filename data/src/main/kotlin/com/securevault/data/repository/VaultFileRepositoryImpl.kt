package com.securevault.data.repository

import com.securevault.data.db.VaultDatabaseManager
import com.securevault.data.db.VaultFolderEntity
import com.securevault.data.db.VaultItemEntity
import com.securevault.data.storage.VaultBlobStorage
import com.securevault.domain.model.VaultFolder
import com.securevault.domain.model.VaultItem
import com.securevault.domain.model.VaultItemType
import com.securevault.domain.model.VaultStats
import com.securevault.domain.repository.VaultFileRepository
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.map
import kotlinx.coroutines.withContext
import java.util.UUID
import javax.inject.Inject
import javax.inject.Singleton

@Singleton
class VaultFileRepositoryImpl @Inject constructor(
    private val dbManager: VaultDatabaseManager,
    private val blobStorage: VaultBlobStorage
) : VaultFileRepository {

    private val dao get() = dbManager.requireDatabase().vaultDao()

    override fun observeActiveItems(folderId: String?): Flow<List<VaultItem>> =
        dao.observeActiveItemsInFolder(folderId).map { list -> list.map { it.toDomain() } }

    override fun observeTrashedItems(): Flow<List<VaultItem>> =
        dao.observeTrashedItems().map { list -> list.map { it.toDomain() } }

    override fun observeFolders(parentId: String?): Flow<List<VaultFolder>> =
        dao.observeFolders(parentId).map { folders ->
            folders.map { entity ->
                VaultFolder(
                    id = entity.id,
                    parentId = entity.parentId,
                    name = entity.name,
                    createdAtEpochMs = entity.createdAtEpochMs,
                    itemCount = dao.countItemsInFolder(entity.id)
                )
            }
        }

    override fun observeStats(): Flow<VaultStats> =
        combine(dao.observeStats(), dao.observeFolderCount()) { stats, folderCount ->
            VaultStats(
                totalFiles = stats.totalFiles,
                totalFolders = folderCount,
                trashedFiles = stats.trashedFiles,
                totalEncryptedBytes = stats.totalEncryptedBytes
            )
        }

    override suspend fun getAllActiveItemsForSearch(): List<VaultItem> =
        withContext(Dispatchers.IO) {
            dao.getAllActiveItems().map { it.toDomain() }
        }

    override suspend fun getItemById(id: String): VaultItem? =
        withContext(Dispatchers.IO) {
            dao.getItemById(id)?.toDomain()
        }

    override suspend fun createFolder(parentId: String?, name: String): VaultFolder =
        withContext(Dispatchers.IO) {
            val cleanName = name.trim()
            require(cleanName.isNotEmpty()) { "Folder name cannot be empty" }
            val entity = VaultFolderEntity(
                id = UUID.randomUUID().toString(),
                parentId = parentId,
                name = cleanName,
                createdAtEpochMs = System.currentTimeMillis()
            )
            dao.upsertFolder(entity)
            VaultFolder(
                id = entity.id,
                parentId = entity.parentId,
                name = entity.name,
                createdAtEpochMs = entity.createdAtEpochMs,
                itemCount = 0
            )
        }

    override suspend fun deleteFolder(folderId: String) = withContext(Dispatchers.IO) {
        dao.deleteFolderById(folderId)
    }

    override suspend fun moveItem(itemId: String, targetFolderId: String?) =
        withContext(Dispatchers.IO) {
            dao.updateItemFolder(itemId, targetFolderId)
        }

    override suspend fun renameItem(itemId: String, newName: String) =
        withContext(Dispatchers.IO) {
            val clean = newName.trim()
            require(clean.isNotEmpty()) { "File name cannot be empty" }
            dao.updateItemName(itemId, clean)
        }

    override suspend fun moveToTrash(itemId: String) = withContext(Dispatchers.IO) {
        dao.markTrashed(itemId, System.currentTimeMillis())
    }

    override suspend fun restoreFromTrash(itemId: String) = withContext(Dispatchers.IO) {
        dao.restoreFromTrash(itemId)
    }

    override suspend fun permanentlyDeleteItem(itemId: String) = withContext(Dispatchers.IO) {
        val item = dao.getItemById(itemId) ?: return@withContext
        // 1. Crypto-shredding: remove DB row containing wrapped FDK (with SQLite secure_delete=ON)
        dao.deleteItemById(itemId)
        // 2. Overwrite & unlink encrypted blob and thumbnail
        blobStorage.secureDelete(blobStorage.blobFile(item.blobUuid))
        item.thumbnailUuid?.let { blobStorage.secureDelete(blobStorage.thumbnailFile(it)) }
    }

    override suspend fun purgeExpiredTrash(retentionDays: Int) = withContext(Dispatchers.IO) {
        val retentionMs = retentionDays.toLong().coerceAtLeast(1L) * 86_400_000L
        val cutoff = System.currentTimeMillis() - retentionMs
        val expired = dao.getExpiredTrashedItems(cutoff)
        expired.forEach { permanentlyDeleteItem(it.id) }
    }

    private fun VaultItemEntity.toDomain(): VaultItem = VaultItem(
        id = id,
        folderId = folderId,
        displayName = displayName,
        mimeType = mimeType,
        itemType = runCatching { VaultItemType.valueOf(itemType) }.getOrDefault(VaultItemType.OTHER),
        sizeBytes = sizeBytes,
        blobUuid = blobUuid,
        thumbnailUuid = thumbnailUuid,
        wrappedFdk = wrappedFdk,
        keyVersion = keyVersion,
        importedAtEpochMs = importedAtEpochMs,
        isTrashed = isTrashed,
        trashedAtEpochMs = trashedAtEpochMs
    )
}
