package com.securevault.data.di

import com.securevault.data.db.VaultDatabaseManager
import com.securevault.data.repository.AndroidBiometricKeystoreGateway
import com.securevault.data.repository.KeyHeaderRepositoryImpl
import com.securevault.data.repository.SecuritySettingsRepositoryImpl
import com.securevault.data.repository.TamperResistantLockoutRepository
import com.securevault.data.repository.VaultFileRepositoryImpl
import com.securevault.data.repository.VaultMediaAndBackupRepositoryImpl
import com.securevault.data.security.DeviceIntegrityVerifier
import com.securevault.domain.repository.BiometricKeystoreGateway
import com.securevault.domain.repository.DeviceIntegrityRepository
import com.securevault.domain.repository.KeyHeaderRepository
import com.securevault.domain.repository.LockoutRepository
import com.securevault.domain.repository.SecuritySettingsRepository
import com.securevault.domain.repository.VaultDatabaseLifecycle
import com.securevault.domain.repository.VaultFileRepository
import com.securevault.domain.repository.VaultMediaAndBackupRepository
import dagger.Binds
import dagger.Module
import dagger.hilt.InstallIn
import dagger.hilt.components.SingletonComponent
import javax.inject.Singleton

@Module
@InstallIn(SingletonComponent::class)
abstract class DataModule {

    @Binds
    @Singleton
    abstract fun bindVaultDatabaseLifecycle(impl: VaultDatabaseManager): VaultDatabaseLifecycle

    @Binds
    @Singleton
    abstract fun bindKeyHeaderRepository(impl: KeyHeaderRepositoryImpl): KeyHeaderRepository

    @Binds
    @Singleton
    abstract fun bindLockoutRepository(impl: TamperResistantLockoutRepository): LockoutRepository

    @Binds
    @Singleton
    abstract fun bindSecuritySettingsRepository(
        impl: SecuritySettingsRepositoryImpl
    ): SecuritySettingsRepository

    @Binds
    @Singleton
    abstract fun bindVaultFileRepository(impl: VaultFileRepositoryImpl): VaultFileRepository

    @Binds
    @Singleton
    abstract fun bindVaultMediaAndBackupRepository(
        impl: VaultMediaAndBackupRepositoryImpl
    ): VaultMediaAndBackupRepository

    @Binds
    @Singleton
    abstract fun bindBiometricGateway(
        impl: AndroidBiometricKeystoreGateway
    ): BiometricKeystoreGateway

    @Binds
    @Singleton
    abstract fun bindDeviceIntegrityRepository(
        impl: DeviceIntegrityVerifier
    ): DeviceIntegrityRepository
}
