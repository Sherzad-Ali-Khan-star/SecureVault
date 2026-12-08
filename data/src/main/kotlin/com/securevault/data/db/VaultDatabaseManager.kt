package com.securevault.data.db

import android.content.Context
import androidx.room.Room
import com.securevault.core.crypto.SecretBytes
import com.securevault.core.crypto.SecureMemory
import com.securevault.domain.repository.VaultDatabaseLifecycle
import dagger.hilt.android.qualifiers.ApplicationContext
import net.zetetic.database.sqlcipher.SupportOpenHelperFactory
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Manages the lifecycle of the SQLCipher-encrypted [VaultDatabase].
 * Only holds an open database handle while the vault is unlocked.
 */
@Singleton
class VaultDatabaseManager @Inject constructor(
    @ApplicationContext private val context: Context
) : VaultDatabaseLifecycle {

    private val lock = Any()
    @Volatile
    private var activeDb: VaultDatabase? = null

    companion object {
        @Volatile
        private var sqlCipherLoaded = false

        private fun ensureSqlCipherLoaded() {
            if (!sqlCipherLoaded) {
                synchronized(this) {
                    if (!sqlCipherLoaded) {
                        System.loadLibrary("sqlcipher")
                        sqlCipherLoaded = true
                    }
                }
            }
        }
    }

    override suspend fun openWithKey(dbKey: SecretBytes) {
        ensureSqlCipherLoaded()
        val dbKeyCopy = dbKey.useRaw { it.copyOf() }
        synchronized(lock) {
            activeDb?.close()
            activeDb = null
            val factory = SupportOpenHelperFactory(dbKeyCopy)
            val db = Room.databaseBuilder(
                context,
                VaultDatabase::class.java,
                VaultDatabase.DATABASE_NAME
            )
                .openHelperFactory(factory)
                .addCallback(VaultDatabase.SECURE_CALLBACK)
                .addMigrations(*VaultDatabase.ALL_MIGRATIONS)
                .build()
            // Force cipher key verification immediately before marking session unlocked
            db.openHelper.writableDatabase
            activeDb = db
        }
        // Note: SQLCipher wipes its internal passphrase copy; wipe our temporary byte copy as well.
        SecureMemory.wipe(dbKeyCopy)
    }

    fun requireDatabase(): VaultDatabase {
        return activeDb ?: throw IllegalStateException("Encrypted database is locked")
    }

    override fun closeAndWipe() {
        synchronized(lock) {
            activeDb?.close()
            activeDb = null
        }
    }
}
