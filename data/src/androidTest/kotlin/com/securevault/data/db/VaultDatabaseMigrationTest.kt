package com.securevault.data.db

import androidx.room.testing.MigrationTestHelper
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import org.junit.Rule
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented Room migration test harness using exported JSON schemas.
 * Add migration steps to [VaultDatabase.ALL_MIGRATIONS] and verify each version jump here.
 */
@RunWith(AndroidJUnit4::class)
class VaultDatabaseMigrationTest {

    @get:Rule
    val helper = MigrationTestHelper(
        InstrumentationRegistry.getInstrumentation(),
        VaultDatabase::class.java
    )

    @Test
    fun createInitialSchemaV1() {
        helper.createDatabase("test-migration-db", 1).apply {
            execSQL(
                """
                INSERT INTO vault_folders (id, parent_id, name, created_at_epoch_ms)
                VALUES ('folder-1', NULL, 'Documents', 1750000000000)
                """.trimIndent()
            )
            close()
        }
    }
}
