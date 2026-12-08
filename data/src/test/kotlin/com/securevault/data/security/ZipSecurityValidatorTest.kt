package com.securevault.data.security

import com.google.common.truth.Truth.assertThat
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.util.zip.ZipEntry
import java.util.zip.ZipOutputStream

class ZipSecurityValidatorTest {

    @Test
    fun `valid zip passes inspection`() {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            zos.putNextEntry(ZipEntry("docs/readme.txt"))
            zos.write("Safe content".encodeToByteArray())
            zos.closeEntry()
        }
        ZipSecurityValidator.inspectZipStream(ByteArrayInputStream(out.toByteArray()))
    }

    @Test
    fun `zip slip traversal entry is blocked`() {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            zos.putNextEntry(ZipEntry("../../etc/passwd"))
            zos.write("malicious".encodeToByteArray())
            zos.closeEntry()
        }
        val ex = assertThrows(UnsafeArchiveException::class.java) {
            ZipSecurityValidator.inspectZipStream(ByteArrayInputStream(out.toByteArray()))
        }
        assertThat(ex.message).contains("traversal")
    }

    @Test
    fun `excessive entry count triggers archive rejection`() {
        val out = ByteArrayOutputStream()
        ZipOutputStream(out).use { zos ->
            for (i in 0..ZipSecurityValidator.MAX_ENTRIES) {
                zos.putNextEntry(ZipEntry("entry_$i.txt"))
                zos.closeEntry()
            }
        }
        assertThrows(UnsafeArchiveException::class.java) {
            ZipSecurityValidator.inspectZipStream(ByteArrayInputStream(out.toByteArray()))
        }
    }
}
