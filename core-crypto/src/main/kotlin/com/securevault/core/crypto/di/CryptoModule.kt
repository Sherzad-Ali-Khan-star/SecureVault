package com.securevault.core.crypto.di

import android.content.Context
import com.securevault.core.crypto.AesGcmCipher
import com.securevault.core.crypto.AndroidKeyStoreManager
import com.securevault.core.crypto.BackupArchiveCrypto
import com.securevault.core.crypto.DefaultKeyDerivationEngine
import com.securevault.core.crypto.KeyDerivationEngine
import com.securevault.core.crypto.KeyHierarchyManager
import com.securevault.core.crypto.LockoutStateCodec
import com.securevault.core.crypto.MacProvider
import com.securevault.core.crypto.StreamingFileCipher
import dagger.Module
import dagger.Provides
import dagger.hilt.InstallIn
import dagger.hilt.android.qualifiers.ApplicationContext
import dagger.hilt.components.SingletonComponent
import java.security.SecureRandom
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
object CryptoModule {

    @Provides
    @Singleton
    fun provideSecureRandom(): SecureRandom = SecureRandom()

    @Provides
    @Singleton
    fun provideKeyDerivationEngine(secureRandom: SecureRandom): KeyDerivationEngine =
        DefaultKeyDerivationEngine(secureRandom)

    @Provides
    @Singleton
    fun provideAesGcmCipher(secureRandom: SecureRandom): AesGcmCipher =
        AesGcmCipher(secureRandom)

    @Provides
    @Singleton
    fun provideKeyHierarchyManager(
        kdfEngine: KeyDerivationEngine,
        aesGcmCipher: AesGcmCipher,
        secureRandom: SecureRandom
    ): KeyHierarchyManager = KeyHierarchyManager(kdfEngine, aesGcmCipher, secureRandom)

    @Provides
    @Singleton
    fun provideStreamingFileCipher(): StreamingFileCipher = StreamingFileCipher()

    @Provides
    @Singleton
    fun provideAndroidKeyStoreManager(
        @ApplicationContext context: Context
    ): AndroidKeyStoreManager = AndroidKeyStoreManager(context)

    @Provides
    @Singleton
    fun provideMacProvider(
        keyStoreManager: AndroidKeyStoreManager
    ): MacProvider = keyStoreManager

    @Provides
    @Singleton
    fun provideLockoutStateCodec(
        macProvider: MacProvider
    ): LockoutStateCodec = LockoutStateCodec(macProvider)

    @Provides
    @Singleton
    fun provideBackupArchiveCrypto(
        kdfEngine: KeyDerivationEngine
    ): BackupArchiveCrypto = BackupArchiveCrypto(kdfEngine)
}
