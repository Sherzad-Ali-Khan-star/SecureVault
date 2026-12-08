package com.securevault.data.db

import androidx.room.ColumnInfo
import androidx.room.Dao
import androidx.room.Database
import androidx.room.Entity
import androidx.room.ForeignKey
import androidx.room.Index
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.PrimaryKey
import androidx.room.Query
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.coroutines.flow.Flow

@Entity(
    tableName = "vault_folders",
    indices = [Index(value = ["parent_id"])]
)
data class VaultFolderEntity(
    @PrimaryKey
    @ColumnInfo(name = "id")
    val id: String,
    @ColumnInfo(name = "parent_id")
    val parentId: String?,
    @ColumnInfo(name = "name")
    val name: String,
    @ColumnInfo(name = "created_at_epoch_ms")
    val createdAtEpochMs: Long
)

@Entity(
    tableName = "vault_items",
    foreignKeys = [
        ForeignKey(
            entity = VaultFolderEntity::class,
            parentColumns = ["id"],
            childColumns = ["folder_id"],
            onDelete = ForeignKey.SET_NULL
        )
    ],
    indices = [
        Index(value = ["folder_id"]),
        Index(value = ["is_trashed"]),
        Index(value = ["blob_uuid"], unique = true)
    ]
)
data class VaultItemEntity(
    @PrimaryKey
    @ColumnInfo(name = "id")
    val id: String,
    @ColumnInfo(name = "folder_id")
    val folderId: String?,
    @ColumnInfo(name = "display_name")
    val displayName: String,
    @ColumnInfo(name = "mime_type")
    val mimeType: String,
    @ColumnInfo(name = "item_type")
    val itemType: String,
    @ColumnInfo(name = "size_bytes")
    val sizeBytes: Long,
    @ColumnInfo(name = "blob_uuid")
    val blobUuid: String,
    @ColumnInfo(name = "thumbnail_uuid")
    val thumbnailUuid: String?,
    @ColumnInfo(name = "wrapped_fdk")
    val wrappedFdk: ByteArray,
    @ColumnInfo(name = "key_version")
    val keyVersion: Int,
    @ColumnInfo(name = "imported_at_epoch_ms")
    val importedAtEpochMs: Long,
    @ColumnInfo(name = "is_trashed")
    val isTrashed: Boolean,
    @ColumnInfo(name = "trashed_at_epoch_ms")
    val trashedAtEpochMs: Long?
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (other !is VaultItemEntity) return false
        return id == other.id && wrappedFdk.contentEquals(other.wrappedFdk)
    }

    override fun hashCode(): Int = id.hashCode() * 31 + wrappedFdk.contentHashCode()
}

data class VaultStatsTuple(
    val totalFiles: Int,
    val trashedFiles: Int,
    val totalEncryptedBytes: Long
)

@Dao
interface VaultDao {
    @Query(
        """
        SELECT * FROM vault_items
        WHERE is_trashed = 0 AND (:folderId IS NULL AND folder_id IS NULL OR folder_id = :folderId)
        ORDER BY imported_at_epoch_ms DESC
        """
    )
    fun observeActiveItemsInFolder(folderId: String?): Flow<List<VaultItemEntity>>

    @Query("SELECT * FROM vault_items WHERE is_trashed = 0 ORDER BY imported_at_epoch_ms DESC")
    fun observeAllActiveItems(): Flow<List<VaultItemEntity>>

    @Query("SELECT * FROM vault_items WHERE is_trashed = 0")
    suspend fun getAllActiveItems(): List<VaultItemEntity>

    @Query("SELECT * FROM vault_items WHERE is_trashed = 1 ORDER BY trashed_at_epoch_ms DESC")
    fun observeTrashedItems(): Flow<List<VaultItemEntity>>

    @Query("SELECT * FROM vault_items WHERE is_trashed = 1 AND trashed_at_epoch_ms <= :cutoffEpochMs")
    suspend fun getExpiredTrashedItems(cutoffEpochMs: Long): List<VaultItemEntity>

    @Query("SELECT * FROM vault_items WHERE id = :id LIMIT 1")
    suspend fun getItemById(id: String): VaultItemEntity?

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertItem(item: VaultItemEntity)

    @Query("UPDATE vault_items SET folder_id = :targetFolderId WHERE id = :itemId")
    suspend fun updateItemFolder(itemId: String, targetFolderId: String?)

    @Query("UPDATE vault_items SET display_name = :newName WHERE id = :itemId")
    suspend fun updateItemName(itemId: String, newName: String)

    @Query("UPDATE vault_items SET is_trashed = 1, trashed_at_epoch_ms = :trashedAt WHERE id = :itemId")
    suspend fun markTrashed(itemId: String, trashedAt: Long)

    @Query("UPDATE vault_items SET is_trashed = 0, trashed_at_epoch_ms = NULL WHERE id = :itemId")
    suspend fun restoreFromTrash(itemId: String)

    @Query("DELETE FROM vault_items WHERE id = :itemId")
    suspend fun deleteItemById(itemId: String)

    @Query(
        """
        SELECT
            COALESCE(SUM(CASE WHEN is_trashed = 0 THEN 1 ELSE 0 END), 0) AS totalFiles,
            COALESCE(SUM(CASE WHEN is_trashed = 1 THEN 1 ELSE 0 END), 0) AS trashedFiles,
            COALESCE(SUM(size_bytes), 0) AS totalEncryptedBytes
        FROM vault_items
        """
    )
    fun observeStats(): Flow<VaultStatsTuple>

    @Query(
        """
        SELECT * FROM vault_folders
        WHERE (:parentId IS NULL AND parent_id IS NULL OR parent_id = :parentId)
        ORDER BY name COLLATE NOCASE ASC
        """
    )
    fun observeFolders(parentId: String?): Flow<List<VaultFolderEntity>>

    @Query("SELECT COUNT(*) FROM vault_folders")
    fun observeFolderCount(): Flow<Int>

    @Query("SELECT COUNT(*) FROM vault_items WHERE is_trashed = 0 AND folder_id = :folderId")
    suspend fun countItemsInFolder(folderId: String): Int

    @Insert(onConflict = OnConflictStrategy.REPLACE)
    suspend fun upsertFolder(folder: VaultFolderEntity)

    @Query("DELETE FROM vault_folders WHERE id = :folderId")
    suspend fun deleteFolderById(folderId: String)
}

@Database(
    entities = [VaultFolderEntity::class, VaultItemEntity::class],
    version = 1,
    exportSchema = true
)
abstract class VaultDatabase : RoomDatabase() {
    abstract fun vaultDao(): VaultDao

    companion object {
        const val DATABASE_NAME = "securevault_encrypted.db"

        // Explicit migration list for Room schema evolution & instrumented migration tests
        val ALL_MIGRATIONS: Array<Migration> = arrayOf(
            // Future migrations: Migration(1, 2) { ... }
        )

        val SECURE_CALLBACK = object : Callback() {
            override fun onOpen(db: SupportSQLiteDatabase) {
                super.onOpen(db)
                // Enforce foreign keys and secure delete (zeroes freed SQLite pages)
                db.execSQL("PRAGMA foreign_keys = ON;")
                db.execSQL("PRAGMA secure_delete = ON;")
            }
        }
    }
}
