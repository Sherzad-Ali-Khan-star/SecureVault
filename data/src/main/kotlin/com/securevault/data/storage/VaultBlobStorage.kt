package com.securevault.data.storage

import android.content.Context
import dagger.hilt.android.qualifiers.ApplicationContext
import java.io.File
import java.io.FileOutputStream
import java.io.RandomAccessFile
import java.security.SecureRandom
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Manages app-private, no-backup filesystem storage for encrypted blobs, encrypted thumbnails,
 * metadata headers, and ephemeral export/view files.
 *
 * Security invariants:
 * - Stored under `context.noBackupFilesDir` so OS auto-backup never picks up blobs.
 * - Blob filenames are opaque random UUIDs with NO file extension and zeroed mtime.
 * - Permanent deletion overwrites bytes + fsyncs before unlinking (best-effort alongside crypto-shredding).
 */
@Singleton
class VaultBlobStorage @Inject constructor(
    @ApplicationContext private val context: Context,
    private val secureRandom: SecureRandom
) {
    private val rootDir: File by lazy {
        File(context.noBackupFilesDir, "securevault").apply { mkdirs() }
    }

    val metaDir: File by lazy { File(rootDir, "meta").apply { mkdirs() } }
    val blobsDir: File by lazy { File(rootDir, "blobs").apply { mkdirs() } }
    val thumbsDir: File by lazy { File(rootDir, "thumbs").apply { mkdirs() } }
    val ephemeralViewDir: File by lazy { File(rootDir, "ephemeral_view").apply { mkdirs() } }
    val ephemeralExportDir: File by lazy {
        File(context.cacheDir, "ephemeral_exports").apply { mkdirs() }
    }

    fun blobFile(blobUuid: String): File = safeChild(blobsDir, blobUuid)

    fun thumbnailFile(thumbUuid: String): File = safeChild(thumbsDir, thumbUuid)

    fun metaFile(name: String): File = safeChild(metaDir, name)

    fun newEphemeralViewFile(id: String): File = safeChild(ephemeralViewDir, id)

    fun newEphemeralExportFile(sanitizedFileName: String): File {
        val clean = sanitizedFileName.replace(Regex("[^a-zA-Z0-9._-]"), "_").take(96)
            .ifBlank { "exported_file" }
        return safeChild(ephemeralExportDir, clean)
    }

    fun writeAtomic(target: File, data: ByteArray) {
        target.parentFile?.mkdirs()
        val temp = File(target.parentFile, "${target.name}.tmp")
        FileOutputStream(temp).use { fos ->
            fos.write(data)
            fos.fd.sync()
        }
        if (!temp.renameTo(target)) {
            temp.copyTo(target, overwrite = true)
            temp.delete()
        }
    }

    fun neutralizeTimestamp(file: File) {
        runCatching { file.setLastModified(0L) }
    }

    fun secureDelete(file: File) {
        if (!file.exists()) return
        runCatching {
            if (file.isFile) {
                val len = file.length()
                if (len > 0L) {
                    RandomAccessFile(file, "rws").use { raf ->
                        val chunk = ByteArray(minOf(len, 65_536L).toInt())
                        var remaining = len
                        raf.seek(0L)
                        while (remaining > 0L) {
                            secureRandom.nextBytes(chunk)
                            val toWrite = minOf(remaining, chunk.size.toLong()).toInt()
                            raf.write(chunk, 0, toWrite)
                            remaining -= toWrite
                        }
                        raf.fd.sync()
                    }
                }
            }
        }
        file.delete()
    }

    fun wipeAllTransientFiles() {
        ephemeralViewDir.listFiles()?.forEach(::secureDelete)
        ephemeralExportDir.listFiles()?.forEach(::secureDelete)
    }

    fun wipeEntireVaultStorage() {
        wipeAllTransientFiles()
        blobsDir.listFiles()?.forEach(::secureDelete)
        thumbsDir.listFiles()?.forEach(::secureDelete)
        metaDir.listFiles()?.forEach(::secureDelete)
        context.deleteDatabase(com.securevault.data.db.VaultDatabase.DATABASE_NAME)
    }

    private fun safeChild(parent: File, childName: String): File {
        require(childName.isNotBlank() && !childName.contains('/') && !childName.contains('\\') && !childName.contains("..")) {
            "Invalid storage identifier"
        }
        val candidate = File(parent, childName).canonicalFile
        val parentCanonical = parent.canonicalFile
        require(candidate.parentFile == parentCanonical || candidate.path.startsWith(parentCanonical.path + File.separator)) {
            "Path traversal blocked"
        }
        return candidate
    }
}
