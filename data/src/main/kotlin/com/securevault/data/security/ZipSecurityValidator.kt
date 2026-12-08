package com.securevault.data.security

import java.io.File
import java.io.InputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipInputStream

class UnsafeArchiveException(message: String) : SecurityException(message)

/**
 * Validates ZIP archives against Zip-Slip path traversal and decompression bombs
 * without trusting declared [ZipEntry.getSize] headers.
 */
object ZipSecurityValidator {

    const val MAX_ENTRIES = 2_000
    const val MAX_TOTAL_UNCOMPRESSED_BYTES = 512L * 1024L * 1024L // 512 MiB
    const val MAX_SINGLE_ENTRY_BYTES = 256L * 1024L * 1024L       // 256 MiB

    fun validateEntryName(entryName: String, virtualRoot: File = File("/virtual_root")): String {
        if (entryName.isBlank() || entryName.contains('\u0000')) {
            throw UnsafeArchiveException("Archive contains an invalid entry name.")
        }
        if (entryName.startsWith("/") || entryName.startsWith("\\") || entryName.contains(":")) {
            throw UnsafeArchiveException("Archive entry uses an absolute or drive path.")
        }
        if (entryName.split('/', '\\').any { it == ".." }) {
            throw UnsafeArchiveException("Archive contains path traversal segments.")
        }
        val rootCanonical = virtualRoot.canonicalFile
        val resolved = File(rootCanonical, entryName).canonicalFile
        if (!resolved.path.startsWith(rootCanonical.path + File.separator)) {
            throw UnsafeArchiveException("Archive entry escapes destination boundary.")
        }
        return entryName
    }

    fun inspectZipStream(inputStream: InputStream) {
        val zis = ZipInputStream(inputStream)
        var entryCount = 0
        var totalUncompressed = 0L
        val buffer = ByteArray(16 * 1024)

        while (true) {
            val entry = zis.nextEntry ?: break
            entryCount++
            if (entryCount > MAX_ENTRIES) {
                throw UnsafeArchiveException("Archive exceeds maximum allowed entry count ($MAX_ENTRIES).")
            }
            validateEntryName(entry.name)

            var entryBytes = 0L
            while (true) {
                val read = zis.read(buffer)
                if (read == -1) break
                entryBytes += read
                totalUncompressed += read
                if (entryBytes > MAX_SINGLE_ENTRY_BYTES || totalUncompressed > MAX_TOTAL_UNCOMPRESSED_BYTES) {
                    throw UnsafeArchiveException("Archive exceeds safe uncompressed size limits (possible decompression bomb).")
                }
            }
            zis.closeEntry()
        }
    }
}
