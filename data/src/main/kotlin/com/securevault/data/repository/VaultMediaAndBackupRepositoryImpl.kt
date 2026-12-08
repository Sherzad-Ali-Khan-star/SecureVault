package com.securevault.data.repository

import android.content.Context
import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.pdf.PdfRenderer
import android.media.MediaMetadataRetriever
import android.net.Uri
import android.os.ParcelFileDescriptor
import android.os.StatFs
import android.provider.OpenableColumns
import androidx.core.content.FileProvider
import androidx.work.Data
import androidx.work.ExistingWorkPolicy
import androidx.work.OneTimeWorkRequestBuilder
import androidx.work.WorkManager
import com.securevault.core.crypto.BackupArchiveCrypto
import com.securevault.core.crypto.KeyHierarchyManager
import com.securevault.core.crypto.SecretChars
import com.securevault.core.crypto.SecureMemory
import com.securevault.core.crypto.StreamPurpose
import com.securevault.core.crypto.StreamingFileCipher
import com.securevault.core.crypto.VaultKeyHeader
import com.securevault.data.db.VaultDatabase
import com.securevault.data.db.VaultDatabaseManager
import com.securevault.data.db.VaultItemEntity
import com.securevault.data.security.ZipSecurityValidator
import com.securevault.data.storage.VaultBlobStorage
import com.securevault.data.worker.VaultImportWorker
import com.securevault.domain.model.VaultItem
import com.securevault.domain.model.VaultItemType
import com.securevault.domain.repository.ExportedFileGrant
import com.securevault.domain.repository.ImportOutcome
import com.securevault.domain.repository.KeyHeaderRepository
import com.securevault.domain.repository.VaultMediaAndBackupRepository
import com.securevault.domain.session.VaultSessionManager
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.File
import java.io.FileInputStream
import java.io.FileOutputStream
import java.io.IOException
import java.nio.channels.FileChannel
import java.nio.channels.SeekableByteChannel
import java.nio.file.StandardOpenOption
import java.util.UUID
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream
import java.util.zip.ZipOutputStream
import javax.inject.Inject
import javax.inject.Singleton

class InsufficientStorageException : IOException("Insufficient free storage to complete encrypted operation.")
class OversizedFileException(maxBytes: Long) : IOException("File exceeds maximum supported size (${maxBytes / (1024 * 1024)} MB).")

@Singleton
class VaultMediaAndBackupRepositoryImpl @Inject constructor(
    @ApplicationContext private val context: Context,
    private val dbManager: VaultDatabaseManager,
    private val blobStorage: VaultBlobStorage,
    private val sessionManager: VaultSessionManager,
    private val keyHierarchyManager: KeyHierarchyManager,
    private val streamingFileCipher: StreamingFileCipher,
    private val backupArchiveCrypto: BackupArchiveCrypto,
    private val keyHeaderRepository: KeyHeaderRepository
) : VaultMediaAndBackupRepository {

    override suspend fun importFromUri(
        sourceUri: Uri,
        targetFolderId: String?
    ): ImportOutcome = withContext(Dispatchers.IO) {
        val meta = queryUriMetadata(sourceUri)
        if (meta.sizeBytes > MAX_SINGLE_FILE_BYTES) {
            throw OversizedFileException(MAX_SINGLE_FILE_BYTES)
        }
        ensureSufficientStorage(meta.sizeBytes + STORAGE_HEADROOM_BYTES)

        val itemType = classifyItemType(meta.mimeType, meta.displayName)
        if (itemType == VaultItemType.ARCHIVE) {
            context.contentResolver.openInputStream(sourceUri)?.use { zipIn ->
                ZipSecurityValidator.inspectZipStream(zipIn)
            } ?: throw IOException("Unable to read source archive.")
        }

        val itemId = UUID.randomUUID().toString()
        val blobUuid = UUID.randomUUID().toString()
        val blobFile = blobStorage.blobFile(blobUuid)
        val fdk = keyHierarchyManager.generateFileDataKey()
        var thumbUuid: String? = null

        try {
            val wrappedFdk = sessionManager.withUnlockedVmk { _, vmk ->
                keyHierarchyManager.wrapFileDataKey(vmk, itemId, KEY_VERSION_INITIAL, fdk)
            }

            // Stream-encrypt directly from SAF InputStream -> encrypted blob on disk (zero plaintext copy)
            val encryptedBytes = context.contentResolver.openInputStream(sourceUri)?.use { srcIn ->
                FileOutputStream(blobFile).use { blobOut ->
                    streamingFileCipher.encryptStream(
                        fdk = fdk,
                        fileId = itemId,
                        keyVersion = KEY_VERSION_INITIAL,
                        purpose = StreamPurpose.FILE_BLOB,
                        plaintextInput = srcIn,
                        ciphertextOutput = blobOut
                    )
                }
            } ?: throw IOException("Unable to open source file stream.")

            blobStorage.neutralizeTimestamp(blobFile)

            // Generate encrypted thumbnail at import time without storing plaintext
            val thumbBytes = generateThumbnailBytes(sourceUri, itemType)
            if (thumbBytes != null) {
                try {
                    val tUuid = UUID.randomUUID().toString()
                    val tFile = blobStorage.thumbnailFile(tUuid)
                    FileOutputStream(tFile).use { tOut ->
                        streamingFileCipher.encryptStream(
                            fdk = fdk,
                            fileId = itemId,
                            keyVersion = KEY_VERSION_INITIAL,
                            purpose = StreamPurpose.THUMBNAIL,
                            plaintextInput = ByteArrayInputStream(thumbBytes),
                            ciphertextOutput = tOut
                        )
                    }
                    blobStorage.neutralizeTimestamp(tFile)
                    thumbUuid = tUuid
                } finally {
                    SecureMemory.wipe(thumbBytes)
                }
            }

            val finalSize = if (meta.sizeBytes > 0L) meta.sizeBytes else encryptedBytes
            val entity = VaultItemEntity(
                id = itemId,
                folderId = targetFolderId,
                displayName = meta.displayName,
                mimeType = meta.mimeType,
                itemType = itemType.name,
                sizeBytes = finalSize,
                blobUuid = blobUuid,
                thumbnailUuid = thumbUuid,
                wrappedFdk = wrappedFdk,
                keyVersion = KEY_VERSION_INITIAL,
                importedAtEpochMs = System.currentTimeMillis(),
                isTrashed = false,
                trashedAtEpochMs = null
            )
            dbManager.requireDatabase().vaultDao().upsertItem(entity)

            val domainItem = entity.toDomain()
            ImportOutcome(
                importedItem = domainItem,
                sourceUri = sourceUri,
                supportsDeleteRequest = sourceUri.scheme == "content"
            )
        } catch (t: Throwable) {
            blobStorage.secureDelete(blobFile)
            thumbUuid?.let { blobStorage.secureDelete(blobStorage.thumbnailFile(it)) }
            throw t
        } finally {
            fdk.close()
        }
    }

    override fun enqueueBackgroundImport(uris: List<Uri>, targetFolderId: String?): String {
        val workId = UUID.randomUUID().toString()
        val inputData = Data.Builder()
            .putStringArray(VaultImportWorker.KEY_URIS, uris.map { it.toString() }.toTypedArray())
            .putString(VaultImportWorker.KEY_FOLDER_ID, targetFolderId)
            .build()
        val request = OneTimeWorkRequestBuilder<VaultImportWorker>()
            .setInputData(inputData)
            .build()
        WorkManager.getInstance(context).enqueueUniqueWork(
            "vault_import_$workId",
            ExistingWorkPolicy.KEEP,
            request
        )
        return workId
    }

    override suspend fun importScannedPdfBytes(
        pdfBytes: ByteArray,
        firstPageThumbnailJpeg: ByteArray?,
        displayName: String,
        targetFolderId: String?
    ): VaultItem = withContext(Dispatchers.IO) {
        ensureSufficientStorage(pdfBytes.size.toLong() + STORAGE_HEADROOM_BYTES)
        val itemId = UUID.randomUUID().toString()
        val blobUuid = UUID.randomUUID().toString()
        val blobFile = blobStorage.blobFile(blobUuid)
        val fdk = keyHierarchyManager.generateFileDataKey()
        var thumbUuid: String? = null

        try {
            val wrappedFdk = sessionManager.withUnlockedVmk { _, vmk ->
                keyHierarchyManager.wrapFileDataKey(vmk, itemId, KEY_VERSION_INITIAL, fdk)
            }
            FileOutputStream(blobFile).use { blobOut ->
                streamingFileCipher.encryptStream(
                    fdk = fdk,
                    fileId = itemId,
                    keyVersion = KEY_VERSION_INITIAL,
                    purpose = StreamPurpose.FILE_BLOB,
                    plaintextInput = ByteArrayInputStream(pdfBytes),
                    ciphertextOutput = blobOut
                )
            }
            blobStorage.neutralizeTimestamp(blobFile)

            if (firstPageThumbnailJpeg != null) {
                val tUuid = UUID.randomUUID().toString()
                val tFile = blobStorage.thumbnailFile(tUuid)
                FileOutputStream(tFile).use { tOut ->
                    streamingFileCipher.encryptStream(
                        fdk = fdk,
                        fileId = itemId,
                        keyVersion = KEY_VERSION_INITIAL,
                        purpose = StreamPurpose.THUMBNAIL,
                        plaintextInput = ByteArrayInputStream(firstPageThumbnailJpeg),
                        ciphertextOutput = tOut
                    )
                }
                blobStorage.neutralizeTimestamp(tFile)
                thumbUuid = tUuid
            }

            val entity = VaultItemEntity(
                id = itemId,
                folderId = targetFolderId,
                displayName = displayName,
                mimeType = "application/pdf",
                itemType = VaultItemType.PDF.name,
                sizeBytes = pdfBytes.size.toLong(),
                blobUuid = blobUuid,
                thumbnailUuid = thumbUuid,
                wrappedFdk = wrappedFdk,
                keyVersion = KEY_VERSION_INITIAL,
                importedAtEpochMs = System.currentTimeMillis(),
                isTrashed = false,
                trashedAtEpochMs = null
            )
            dbManager.requireDatabase().vaultDao().upsertItem(entity)
            entity.toDomain()
        } catch (t: Throwable) {
            blobStorage.secureDelete(blobFile)
            thumbUuid?.let { blobStorage.secureDelete(blobStorage.thumbnailFile(it)) }
            throw t
        } finally {
            fdk.close()
            SecureMemory.wipe(pdfBytes)
            SecureMemory.wipe(firstPageThumbnailJpeg)
        }
    }

    override suspend fun copyItem(itemId: String, targetFolderId: String?): VaultItem =
        withContext(Dispatchers.IO) {
            val source = dbManager.requireDatabase().vaultDao().getItemById(itemId)?.toDomain()
                ?: throw IllegalArgumentException("Source item not found.")
            ensureSufficientStorage(source.sizeBytes + STORAGE_HEADROOM_BYTES)

            val newId = UUID.randomUUID().toString()
            val newBlobUuid = UUID.randomUUID().toString()
            val newBlobFile = blobStorage.blobFile(newBlobUuid)
            val srcFdk = sessionManager.unwrapFileDataKey(source)
            val dstFdk = keyHierarchyManager.generateFileDataKey()
            var newThumbUuid: String? = null

            try {
                val newWrappedFdk = sessionManager.withUnlockedVmk { _, vmk ->
                    keyHierarchyManager.wrapFileDataKey(vmk, newId, KEY_VERSION_INITIAL, dstFdk)
                }

                // Pipe decrypted stream directly into new encrypted stream in memory (zero plaintext on disk)
                FileInputStream(blobStorage.blobFile(source.blobUuid)).use { srcCipherIn ->
                    streamingFileCipher.openDecryptingStream(
                        fdk = srcFdk,
                        fileId = source.id,
                        keyVersion = source.keyVersion,
                        purpose = StreamPurpose.FILE_BLOB,
                        ciphertextInput = srcCipherIn
                    ).use { plainPipeIn ->
                        FileOutputStream(newBlobFile).use { dstOut ->
                            streamingFileCipher.encryptStream(
                                fdk = dstFdk,
                                fileId = newId,
                                keyVersion = KEY_VERSION_INITIAL,
                                purpose = StreamPurpose.FILE_BLOB,
                                plaintextInput = plainPipeIn,
                                ciphertextOutput = dstOut
                            )
                        }
                    }
                }
                blobStorage.neutralizeTimestamp(newBlobFile)

                source.thumbnailUuid?.let { oldThumb ->
                    val tFile = blobStorage.thumbnailFile(oldThumb)
                    if (tFile.exists()) {
                        val tUuid = UUID.randomUUID().toString()
                        val dstThumb = blobStorage.thumbnailFile(tUuid)
                        FileInputStream(tFile).use { srcThumbIn ->
                            streamingFileCipher.openDecryptingStream(
                                fdk = srcFdk,
                                fileId = source.id,
                                keyVersion = source.keyVersion,
                                purpose = StreamPurpose.THUMBNAIL,
                                ciphertextInput = srcThumbIn
                            ).use { plainThumbIn ->
                                FileOutputStream(dstThumb).use { dstThumbOut ->
                                    streamingFileCipher.encryptStream(
                                        fdk = dstFdk,
                                        fileId = newId,
                                        keyVersion = KEY_VERSION_INITIAL,
                                        purpose = StreamPurpose.THUMBNAIL,
                                        plaintextInput = plainThumbIn,
                                        ciphertextOutput = dstThumbOut
                                    )
                                }
                            }
                        }
                        blobStorage.neutralizeTimestamp(dstThumb)
                        newThumbUuid = tUuid
                    }
                }

                val copiedEntity = VaultItemEntity(
                    id = newId,
                    folderId = targetFolderId,
                    displayName = "Copy of ${source.displayName}",
                    mimeType = source.mimeType,
                    itemType = source.itemType.name,
                    sizeBytes = source.sizeBytes,
                    blobUuid = newBlobUuid,
                    thumbnailUuid = newThumbUuid,
                    wrappedFdk = newWrappedFdk,
                    keyVersion = KEY_VERSION_INITIAL,
                    importedAtEpochMs = System.currentTimeMillis(),
                    isTrashed = false,
                    trashedAtEpochMs = null
                )
                dbManager.requireDatabase().vaultDao().upsertItem(copiedEntity)
                copiedEntity.toDomain()
            } catch (t: Throwable) {
                blobStorage.secureDelete(newBlobFile)
                newThumbUuid?.let { blobStorage.secureDelete(blobStorage.thumbnailFile(it)) }
                throw t
            } finally {
                srcFdk.close()
                dstFdk.close()
            }
        }

    override suspend fun loadDecryptedThumbnail(item: VaultItem): ByteArray? =
        withContext(Dispatchers.IO) {
            sessionManager.getThumbnailCache(item.id)?.let { return@withContext it }
            val thumbUuid = item.thumbnailUuid ?: return@withContext null
            val thumbFile = blobStorage.thumbnailFile(thumbUuid)
            if (!thumbFile.exists()) return@withContext null

            val fdk = sessionManager.unwrapFileDataKey(item)
            try {
                val out = ByteArrayOutputStream(16_384)
                FileInputStream(thumbFile).use { fis ->
                    streamingFileCipher.decryptStream(
                        fdk = fdk,
                        fileId = item.id,
                        keyVersion = item.keyVersion,
                        purpose = StreamPurpose.THUMBNAIL,
                        ciphertextInput = fis,
                        plaintextOutput = out
                    )
                }
                val bytes = out.toByteArray()
                sessionManager.putThumbnailCache(item.id, bytes)
                bytes
            } finally {
                fdk.close()
            }
        }

    override suspend fun decryptToMemory(item: VaultItem, maxBytes: Int): ByteArray =
        withContext(Dispatchers.IO) {
            if (item.sizeBytes > maxBytes) {
                throw OversizedFileException(maxBytes.toLong())
            }
            val blobFile = blobStorage.blobFile(item.blobUuid)
            val fdk = sessionManager.unwrapFileDataKey(item)
            try {
                val out = ByteArrayOutputStream(item.sizeBytes.toInt().coerceAtLeast(1024))
                FileInputStream(blobFile).use { fis ->
                    streamingFileCipher.decryptStream(
                        fdk = fdk,
                        fileId = item.id,
                        keyVersion = item.keyVersion,
                        purpose = StreamPurpose.FILE_BLOB,
                        ciphertextInput = fis,
                        plaintextOutput = out
                    )
                }
                out.toByteArray()
            } finally {
                fdk.close()
            }
        }

    override fun openSeekableDecryptedChannel(item: VaultItem): SeekableByteChannel {
        val blobFile = blobStorage.blobFile(item.blobUuid)
        val fdk = sessionManager.unwrapFileDataKey(item)
        return try {
            val fileChannel = FileChannel.open(blobFile.toPath(), StandardOpenOption.READ)
            val decryptingChannel = streamingFileCipher.openSeekableDecryptingChannel(
                fdk = fdk,
                fileId = item.id,
                keyVersion = item.keyVersion,
                purpose = StreamPurpose.FILE_BLOB,
                ciphertextChannel = fileChannel
            )
            object : SeekableByteChannel by decryptingChannel {
                override fun close() {
                    try {
                        decryptingChannel.close()
                    } finally {
                        fdk.close()
                    }
                }
            }
        } catch (t: Throwable) {
            fdk.close()
            throw t
        }
    }

    override suspend fun decryptToEphemeralViewFile(item: VaultItem): File =
        withContext(Dispatchers.IO) {
            val tempFile = blobStorage.newEphemeralViewFile(UUID.randomUUID().toString())
            val fdk = sessionManager.unwrapFileDataKey(item)
            try {
                FileInputStream(blobStorage.blobFile(item.blobUuid)).use { fis ->
                    FileOutputStream(tempFile).use { fos ->
                        streamingFileCipher.decryptStream(
                            fdk = fdk,
                            fileId = item.id,
                            keyVersion = item.keyVersion,
                            purpose = StreamPurpose.FILE_BLOB,
                            ciphertextInput = fis,
                            plaintextOutput = fos
                        )
                    }
                }
                tempFile
            } catch (t: Throwable) {
                blobStorage.secureDelete(tempFile)
                throw t
            } finally {
                fdk.close()
            }
        }

    override fun secureDeleteTempFile(file: File) {
        blobStorage.secureDelete(file)
    }

    override suspend fun prepareExport(
        item: VaultItem,
        encryptedExport: Boolean,
        exportPassphrase: SecretChars?
    ): ExportedFileGrant = withContext(Dispatchers.IO) {
        val fileName = if (encryptedExport) "${item.displayName}.svenc" else item.displayName
        val exportFile = blobStorage.newEphemeralExportFile(fileName)
        val fdk = sessionManager.unwrapFileDataKey(item)

        try {
            if (!encryptedExport) {
                FileInputStream(blobStorage.blobFile(item.blobUuid)).use { fis ->
                    FileOutputStream(exportFile).use { fos ->
                        streamingFileCipher.decryptStream(
                            fdk = fdk,
                            fileId = item.id,
                            keyVersion = item.keyVersion,
                            purpose = StreamPurpose.FILE_BLOB,
                            ciphertextInput = fis,
                            plaintextOutput = fos
                        )
                    }
                }
            } else {
                val pass = requireNotNull(exportPassphrase) { "Passphrase required for encrypted export." }
                FileInputStream(blobStorage.blobFile(item.blobUuid)).use { fis ->
                    streamingFileCipher.openDecryptingStream(
                        fdk = fdk,
                        fileId = item.id,
                        keyVersion = item.keyVersion,
                        purpose = StreamPurpose.FILE_BLOB,
                        ciphertextInput = fis
                    ).use { plainIn ->
                        FileOutputStream(exportFile).use { fos ->
                            backupArchiveCrypto.encryptBackup(
                                backupPassphrase = pass,
                                vaultId = item.id,
                                createdAtEpochMs = System.currentTimeMillis(),
                                plaintextArchiveInput = plainIn,
                                encryptedArchiveOutput = fos
                            )
                        }
                    }
                }
            }

            val shareUri = FileProvider.getUriForFile(
                context,
                "${context.packageName}.exportprovider",
                exportFile
            )
            ExportedFileGrant(
                shareUri = shareUri,
                mimeType = if (encryptedExport) "application/octet-stream" else item.mimeType,
                displayName = fileName,
                cleanup = { blobStorage.secureDelete(exportFile) }
            )
        } catch (t: Throwable) {
            blobStorage.secureDelete(exportFile)
            throw t
        } finally {
            fdk.close()
        }
    }

    override suspend fun exportAuthenticatedBackup(
        destinationUri: Uri,
        backupPassphrase: SecretChars
    ) = withContext(Dispatchers.IO) {
        val header = keyHeaderRepository.loadHeader()
            ?: throw IllegalStateException("Vault is not initialized.")
        // Strip biometric slot before backing up so restore cleanly uses password/recovery key
        val portableHeader = header.copy(biometricSlot = null)

        // Stage an inner ZIP containing already-encrypted vault artifacts (zero plaintext!)
        val stagingFile = blobStorage.newEphemeralViewFile("bk_stage_${UUID.randomUUID()}")
        try {
            ZipOutputStream(FileOutputStream(stagingFile)).use { zos ->
                zos.putNextEntry(ZipEntry("vault_header.bin"))
                zos.write(portableHeader.serialize())
                zos.closeEntry()

                // Flush SQLCipher WAL before copying encrypted DB file
                dbManager.requireDatabase().openHelper.writableDatabase.query("PRAGMA wal_checkpoint(FULL);").close()
                val dbFile = context.getDatabasePath(VaultDatabase.DATABASE_NAME)
                if (dbFile.exists()) {
                    zos.putNextEntry(ZipEntry("db/${VaultDatabase.DATABASE_NAME}"))
                    FileInputStream(dbFile).use { it.copyTo(zos) }
                    zos.closeEntry()
                }

                blobStorage.blobsDir.listFiles()?.forEach { blob ->
                    zos.putNextEntry(ZipEntry("blobs/${blob.name}"))
                    FileInputStream(blob).use { it.copyTo(zos) }
                    zos.closeEntry()
                }

                blobStorage.thumbsDir.listFiles()?.forEach { thumb ->
                    zos.putNextEntry(ZipEntry("thumbs/${thumb.name}"))
                    FileInputStream(thumb).use { it.copyTo(zos) }
                    zos.closeEntry()
                }
            }

            context.contentResolver.openOutputStream(destinationUri)?.use { safOut ->
                FileInputStream(stagingFile).use { stageIn ->
                    backupArchiveCrypto.encryptBackup(
                        backupPassphrase = backupPassphrase,
                        vaultId = header.vaultId,
                        createdAtEpochMs = System.currentTimeMillis(),
                        plaintextArchiveInput = stageIn,
                        encryptedArchiveOutput = safOut
                    )
                }
            } ?: throw IOException("Unable to open backup destination URI.")
        } finally {
            blobStorage.secureDelete(stagingFile)
        }
    }

    override suspend fun restoreAuthenticatedBackup(
        sourceUri: Uri,
        backupPassphrase: SecretChars
    ) = withContext(Dispatchers.IO) {
        val totalSize = queryUriMetadata(sourceUri).sizeBytes
        val decryptedStageZip = blobStorage.newEphemeralViewFile("restore_stage_${UUID.randomUUID()}")
        val extractStageDir = File(blobStorage.ephemeralViewDir, "restore_extract_${UUID.randomUUID()}")

        try {
            // Step 1: Verify header version + whole-archive HMAC and decrypt to private staging zip
            FileOutputStream(decryptedStageZip).use { stageOut ->
                backupArchiveCrypto.verifyAndDecryptBackup(
                    backupPassphrase = backupPassphrase,
                    openArchiveStream = {
                        context.contentResolver.openInputStream(sourceUri)
                            ?: throw IOException("Unable to read backup file.")
                    },
                    totalArchiveLengthBytes = if (totalSize > 0L) totalSize else measureStreamLength(sourceUri),
                    plaintextArchiveOutput = stageOut
                )
            }

            // Step 2: Inspect staged ZIP for Zip-Slip and decompression bomb attacks
            FileInputStream(decryptedStageZip).use { ZipSecurityValidator.inspectZipStream(it) }

            // Step 3: Extract to isolated staging directory & validate header
            extractStageDir.mkdirs()
            ZipInputStream(FileInputStream(decryptedStageZip)).use { zis ->
                while (true) {
                    val entry = zis.nextEntry ?: break
                    val safeRel = ZipSecurityValidator.validateEntryName(entry.name, extractStageDir)
                    val outFile = File(extractStageDir, safeRel).canonicalFile
                    if (entry.isDirectory) {
                        outFile.mkdirs()
                    } else {
                        outFile.parentFile?.mkdirs()
                        FileOutputStream(outFile).use { zis.copyTo(it) }
                    }
                    zis.closeEntry()
                }
            }

            val restoredHeaderFile = File(extractStageDir, "vault_header.bin")
            if (!restoredHeaderFile.exists()) {
                throw IllegalStateException("Backup archive missing vault_header.bin")
            }
            val restoredHeader = VaultKeyHeader.deserialize(restoredHeaderFile.readBytes())

            // Step 4: Only after full verification succeeds, lock current session and swap vault data
            sessionManager.lockVault()
            blobStorage.wipeEntireVaultStorage()

            keyHeaderRepository.saveHeader(restoredHeader)

            val restoredDb = File(extractStageDir, "db/${VaultDatabase.DATABASE_NAME}")
            if (restoredDb.exists()) {
                val targetDb = context.getDatabasePath(VaultDatabase.DATABASE_NAME)
                targetDb.parentFile?.mkdirs()
                restoredDb.copyTo(targetDb, overwrite = true)
            }

            File(extractStageDir, "blobs").listFiles()?.forEach { f ->
                f.copyTo(blobStorage.blobFile(f.name), overwrite = true)
            }
            File(extractStageDir, "thumbs").listFiles()?.forEach { f ->
                f.copyTo(blobStorage.thumbnailFile(f.name), overwrite = true)
            }
        } finally {
            blobStorage.secureDelete(decryptedStageZip)
            extractStageDir.walkBottomUp().forEach { blobStorage.secureDelete(it) }
        }
    }

    private fun measureStreamLength(uri: Uri): Long {
        var total = 0L
        val buf = ByteArray(16 * 1024)
        context.contentResolver.openInputStream(uri)?.use { input ->
            while (true) {
                val r = input.read(buf)
                if (r == -1) break
                total += r
            }
        }
        return total
    }

    private fun ensureSufficientStorage(requiredBytes: Long) {
        val stat = StatFs(blobStorage.blobsDir.absolutePath)
        val available = stat.availableBytes
        if (available < requiredBytes.coerceAtLeast(STORAGE_HEADROOM_BYTES)) {
            throw InsufficientStorageException()
        }
    }

    private data class UriMetadata(val displayName: String, val mimeType: String, val sizeBytes: Long)

    private fun queryUriMetadata(uri: Uri): UriMetadata {
        val mime = context.contentResolver.getType(uri) ?: "application/octet-stream"
        var name = "imported_${System.currentTimeMillis()}"
        var size = -1L
        context.contentResolver.query(
            uri,
            arrayOf(OpenableColumns.DISPLAY_NAME, OpenableColumns.SIZE),
            null,
            null,
            null
        )?.use { cursor ->
            if (cursor.moveToFirst()) {
                val nameIdx = cursor.getColumnIndex(OpenableColumns.DISPLAY_NAME)
                val sizeIdx = cursor.getColumnIndex(OpenableColumns.SIZE)
                if (nameIdx >= 0) cursor.getString(nameIdx)?.let { if (it.isNotBlank()) name = it }
                if (sizeIdx >= 0 && !cursor.isNull(sizeIdx)) size = cursor.getLong(sizeIdx)
            }
        }
        return UriMetadata(name, mime, size)
    }

    private fun classifyItemType(mimeType: String, name: String): VaultItemType {
        val lowerName = name.lowercase()
        return when {
            mimeType.startsWith("image/") -> VaultItemType.PHOTO
            mimeType.startsWith("video/") -> VaultItemType.VIDEO
            mimeType == "application/pdf" || lowerName.endsWith(".pdf") -> VaultItemType.PDF
            mimeType == "application/zip" || mimeType == "application/x-zip-compressed" ||
                lowerName.endsWith(".zip") -> VaultItemType.ARCHIVE
            mimeType.startsWith("text/") || lowerName.endsWith(".txt") || lowerName.endsWith(".md") ->
                VaultItemType.DOCUMENT
            else -> VaultItemType.OTHER
        }
    }

    private fun generateThumbnailBytes(uri: Uri, type: VaultItemType): ByteArray? {
        return runCatching {
            val bitmap: Bitmap? = when (type) {
                VaultItemType.PHOTO -> decodeSampledBitmapFromUri(uri, 256, 256)
                VaultItemType.VIDEO -> {
                    val retriever = MediaMetadataRetriever()
                    try {
                        retriever.setDataSource(context, uri)
                        retriever.getFrameAtTime(0L, MediaMetadataRetriever.OPTION_CLOSEST_SYNC)
                            ?.let { scaleBitmap(it, 256) }
                    } finally {
                        retriever.release()
                    }
                }
                VaultItemType.PDF -> {
                    context.contentResolver.openFileDescriptor(uri, "r")?.use { pfd ->
                        renderPdfFirstPageThumbnail(pfd)
                    }
                }
                else -> null
            }

            bitmap?.let { bmp ->
                try {
                    val out = ByteArrayOutputStream(8192)
                    bmp.compress(Bitmap.CompressFormat.JPEG, 75, out)
                    out.toByteArray()
                } finally {
                    bmp.recycle()
                }
            }
        }.getOrNull()
    }

    private fun decodeSampledBitmapFromUri(uri: Uri, reqWidth: Int, reqHeight: Int): Bitmap? {
        val bounds = BitmapFactory.Options().apply { inJustDecodeBounds = true }
        context.contentResolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, bounds)
        }
        if (bounds.outWidth <= 0 || bounds.outHeight <= 0) return null

        var inSampleSize = 1
        while (bounds.outHeight / inSampleSize > reqHeight * 2 ||
            bounds.outWidth / inSampleSize > reqWidth * 2
        ) {
            inSampleSize *= 2
        }
        val opts = BitmapFactory.Options().apply { this.inSampleSize = inSampleSize }
        return context.contentResolver.openInputStream(uri)?.use {
            BitmapFactory.decodeStream(it, null, opts)
        }?.let { scaleBitmap(it, 256) }
    }

    private fun renderPdfFirstPageThumbnail(pfd: ParcelFileDescriptor): Bitmap? {
        val renderer = PdfRenderer(pfd)
        return try {
            if (renderer.pageCount <= 0) return null
            val page = renderer.openPage(0)
            try {
                val width = 256
                val height = ((page.height.toFloat() / page.width.coerceAtLeast(1)) * width)
                    .toInt().coerceIn(64, 512)
                val bmp = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888)
                page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                bmp
            } finally {
                page.close()
            }
        } finally {
            renderer.close()
        }
    }

    private fun scaleBitmap(src: Bitmap, maxDim: Int): Bitmap {
        val ratio = minOf(
            maxDim.toFloat() / src.width.coerceAtLeast(1),
            maxDim.toFloat() / src.height.coerceAtLeast(1)
        )
        if (ratio >= 1f) return src
        val scaled = Bitmap.createScaledBitmap(
            src,
            (src.width * ratio).toInt().coerceAtLeast(1),
            (src.height * ratio).toInt().coerceAtLeast(1),
            true
        )
        if (scaled !== src) src.recycle()
        return scaled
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

    companion object {
        private const val KEY_VERSION_INITIAL = 1
        private const val MAX_SINGLE_FILE_BYTES = 2L * 1024L * 1024L * 1024L // 2 GiB
        private const val STORAGE_HEADROOM_BYTES = 32L * 1024L * 1024L        // 32 MiB
    }
}
