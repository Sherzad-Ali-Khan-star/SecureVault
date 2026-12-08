package com.securevault.domain.repository

import android.net.Uri
import com.securevault.core.crypto.SecretChars
import com.securevault.domain.model.VaultItem
import java.io.File
import java.nio.channels.SeekableByteChannel

data class ImportOutcome(
    val importedItem: VaultItem,
    val sourceUri: Uri,
    val supportsDeleteRequest: Boolean
)

data class ExportedFileGrant(
    val shareUri: Uri,
    val mimeType: String,
    val displayName: String,
    val cleanup: () -> Unit
)

interface VaultMediaAndBackupRepository {
    /**
     * Stream-encrypts a SAF/PhotoPicker [sourceUri] directly into an opaque UUID blob.
     * Validates available storage, file size ceiling, and ZIP safety (zip-slip & bomb guards).
     */
    suspend fun importFromUri(
        sourceUri: Uri,
        targetFolderId: String?
    ): ImportOutcome

    /**
     * Enqueues a resumable WorkManager background import job for large or multi-file batches.
     */
    fun enqueueBackgroundImport(uris: List<Uri>, targetFolderId: String?): String

    /**
     * Encrypts in-memory scanned JPEG/RGB frames rendered as a PDF directly into the vault
     * without ever writing frames or PDF to public storage.
     */
    suspend fun importScannedPdfBytes(
        pdfBytes: ByteArray,
        firstPageThumbnailJpeg: ByteArray?,
        displayName: String,
        targetFolderId: String?
    ): VaultItem

    /**
     * Copies an existing vault item to [targetFolderId] with a fresh FileDataKey,
     * re-encrypting stream-to-stream without touching plaintext on disk.
     */
    suspend fun copyItem(itemId: String, targetFolderId: String?): VaultItem

    /**
     * Decrypts a thumbnail into an in-memory [ByteArray] (or returns cached copy).
     */
    suspend fun loadDecryptedThumbnail(item: VaultItem): ByteArray?

    /**
     * Decrypts a small/medium image or text document directly into RAM.
     */
    suspend fun decryptToMemory(item: VaultItem, maxBytes: Int = 32 * 1024 * 1024): ByteArray

    /**
     * Opens a random-access [SeekableByteChannel] for streaming Media3 video playback.
     */
    fun openSeekableDecryptedChannel(item: VaultItem): SeekableByteChannel

    /**
     * Creates a short-lived app-private `noBackupFilesDir` decrypted file solely when an OS
     * renderer (like [android.graphics.pdf.PdfRenderer]) strictly requires a seekable FileDescriptor.
     * Callers MUST invoke [secureDeleteTempFile] on close.
     */
    suspend fun decryptToEphemeralViewFile(item: VaultItem): File

    fun secureDeleteTempFile(file: File)

    /**
     * Exports a single file to `ephemeral_exports` (plaintext) or `.svenc` (encrypted)
     * and returns a FileProvider URI grant.
     */
    suspend fun prepareExport(
        item: VaultItem,
        encryptedExport: Boolean,
        exportPassphrase: SecretChars?
    ): ExportedFileGrant

    /**
     * Creates a whole-archive authenticated offline backup at a user-selected SAF destination URI.
     */
    suspend fun exportAuthenticatedBackup(
        destinationUri: Uri,
        backupPassphrase: SecretChars
    )

    /**
     * Validates archive version and whole-archive HMAC BEFORE modifying live vault data.
     */
    suspend fun restoreAuthenticatedBackup(
        sourceUri: Uri,
        backupPassphrase: SecretChars
    )
}
