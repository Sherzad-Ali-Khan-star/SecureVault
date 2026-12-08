package com.securevault.domain

import com.google.common.truth.Truth.assertThat
import com.securevault.core.crypto.DefaultKeyDerivationEngine
import com.securevault.core.crypto.HardwareBackingTier
import com.securevault.core.crypto.KdfAlgorithm
import com.securevault.core.crypto.KdfParams
import com.securevault.core.crypto.KeyDerivationEngine
import com.securevault.core.crypto.KeyHierarchyManager
import com.securevault.core.crypto.LockoutPolicy
import com.securevault.core.crypto.LockoutState
import com.securevault.core.crypto.SecretBytes
import com.securevault.core.crypto.SecretChars
import com.securevault.core.crypto.VaultKeyHeader
import com.securevault.domain.model.VaultItem
import com.securevault.domain.model.VaultItemType
import com.securevault.domain.model.VaultSecuritySettings
import com.securevault.domain.repository.BiometricKeystoreGateway
import com.securevault.domain.repository.KeyHeaderRepository
import com.securevault.domain.repository.LockoutRepository
import com.securevault.domain.repository.SecuritySettingsRepository
import com.securevault.domain.repository.VaultDatabaseLifecycle
import com.securevault.domain.session.VaultSessionManager
import com.securevault.domain.session.VaultSessionState
import com.securevault.domain.usecase.InitializeVaultUseCase
import com.securevault.domain.usecase.UnlockOutcome
import com.securevault.domain.usecase.UnlockWithPasswordUseCase
import com.securevault.domain.usecase.UnlockWithRecoveryKeyUseCase
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.test.runTest
import org.junit.Assert.assertThrows
import org.junit.Test
import javax.crypto.Cipher

class AuthAndSessionTest {

    private val fastKdf = object : KeyDerivationEngine {
        private val delegate = DefaultKeyDerivationEngine()
        override fun deriveKey(secret: SecretChars, params: KdfParams): SecretBytes =
            delegate.deriveKey(secret, params)

        override fun deriveNewKeyWithFallback(secret: SecretChars): Pair<KdfParams, SecretBytes> {
            val salt = KdfParams.generateSalt()
            val params = KdfParams.forKnownVector(KdfAlgorithm.ARGON2_ID, salt, 32_768, 2, 1)
            return params to delegate.deriveKey(secret, params)
        }
    }

    private val keyHierarchy = KeyHierarchyManager(kdfEngine = fastKdf)
    private val fakeDbLifecycle = FakeDbLifecycle()
    private val headerRepo = FakeKeyHeaderRepository()
    private val lockoutRepo = FakeLockoutRepository()
    private val settingsRepo = FakeSettingsRepository()
    private val bioGateway = FakeBiometricGateway()
    private val sessionManager = VaultSessionManager(keyHierarchy, fakeDbLifecycle)

    @Test
    fun `setup, lock, password unlock, wrong password lockout, and recovery rotation flow`() = runTest {
        val initUseCase = InitializeVaultUseCase(
            headerRepo, lockoutRepo, settingsRepo, keyHierarchy, sessionManager
        )
        val unlockPwdUseCase = UnlockWithPasswordUseCase(
            headerRepo, lockoutRepo, bioGateway, keyHierarchy, sessionManager
        )
        val recoveryUseCase = UnlockWithRecoveryKeyUseCase(
            headerRepo, lockoutRepo, keyHierarchy, sessionManager
        )

        val recoveryKey = initUseCase.generateRecoveryKey()
        val recoveryCharsCopy = recoveryKey.useChars { it.copyOf() }

        SecretChars.copyFrom("StrongVaultPass!99".toCharArray()).use { p1 ->
            SecretChars.copyFrom("StrongVaultPass!99".toCharArray()).use { p2 ->
                val result = initUseCase(p1, p2, recoveryKey)
                assertThat(result.isSuccess).isTrue()
            }
        }
        assertThat(sessionManager.sessionState.value).isInstanceOf(VaultSessionState.Unlocked::class.java)
        assertThat(fakeDbLifecycle.isOpen).isTrue()

        // Populate search index and thumbnail cache, then lock
        val dummyItem = VaultItem(
            id = "item-1",
            folderId = null,
            displayName = "Passport.pdf",
            mimeType = "application/pdf",
            itemType = VaultItemType.PDF,
            sizeBytes = 1024L,
            blobUuid = "uuid-1",
            thumbnailUuid = null,
            wrappedFdk = byteArrayOf(1, 2, 3),
            keyVersion = 1,
            importedAtEpochMs = 1L
        )
        sessionManager.updateSearchIndex(listOf(dummyItem))
        val thumbBuf = byteArrayOf(9, 8, 7, 6)
        sessionManager.putThumbnailCache("item-1", thumbBuf)
        assertThat(sessionManager.searchInMemory("passport")).hasSize(1)

        var cleanupCalled = false
        sessionManager.registerCleanupHook { cleanupCalled = true }

        // Lock must wipe keys, DB, search index, and thumbnail cache
        sessionManager.lockVault()
        assertThat(sessionManager.sessionState.value).isEqualTo(VaultSessionState.Locked)
        assertThat(fakeDbLifecycle.isOpen).isFalse()
        assertThat(sessionManager.searchInMemory("passport")).isEmpty()
        assertThat(sessionManager.getThumbnailCache("item-1")).isNull()
        assertThat(thumbBuf.all { it == 0.toByte() }).isTrue()
        assertThat(cleanupCalled).isTrue()
        assertThrows(IllegalStateException::class.java) {
            sessionManager.withUnlockedVmk { _, _ -> }
        }

        // Wrong password 3 times triggers 30s lockout
        SecretChars.copyFrom("WrongPassword!123".toCharArray()).use { wrong ->
            assertThat(unlockPwdUseCase(wrong)).isInstanceOf(UnlockOutcome.WrongCredentials::class.java)
            assertThat(unlockPwdUseCase(wrong)).isInstanceOf(UnlockOutcome.WrongCredentials::class.java)
            val third = unlockPwdUseCase(wrong) as UnlockOutcome.WrongCredentials
            assertThat(third.remainingLockoutMs).isEqualTo(30_000L)
        }

        // Subsequent attempt while locked out returns LockedOut even with right password
        SecretChars.copyFrom("StrongVaultPass!99".toCharArray()).use { right ->
            assertThat(unlockPwdUseCase(right)).isInstanceOf(UnlockOutcome.LockedOut::class.java)
        }

        // Advance monotonic clock past 30s and unlock cleanly
        lockoutRepo.elapsedMs += 31_000L
        SecretChars.copyFrom("StrongVaultPass!99".toCharArray()).use { right ->
            assertThat(unlockPwdUseCase(right)).isEqualTo(UnlockOutcome.Success)
        }

        // Lock and recover with Recovery Key to a new password
        sessionManager.lockVault()
        SecretChars.copyFrom("NewRotatedPass!2026".toCharArray()).use { newP1 ->
            SecretChars.copyFrom("NewRotatedPass!2026".toCharArray()).use { newP2 ->
                val recoveryResult = recoveryUseCase(recoveryCharsCopy, newP1, newP2)
                assertThat(recoveryResult.isSuccess).isTrue()
            }
        }
        assertThat(sessionManager.sessionState.value).isInstanceOf(VaultSessionState.Unlocked::class.java)
        recoveryKey.close()
    }

    private class FakeDbLifecycle : VaultDatabaseLifecycle {
        var isOpen = false
        override suspend fun openWithKey(dbKey: SecretBytes) { isOpen = true }
        override fun closeAndWipe() { isOpen = false }
    }

    private class FakeKeyHeaderRepository : KeyHeaderRepository {
        private var header: VaultKeyHeader? = null
        override suspend fun isVaultInitialized(): Boolean = header != null
        override suspend fun loadHeader(): VaultKeyHeader? = header
        override suspend fun saveHeader(header: VaultKeyHeader) { this.header = header }
        override suspend fun deleteAllVaultDataForWipe() { header = null }
    }

    private class FakeLockoutRepository : LockoutRepository {
        var elapsedMs = 10_000L
        var epochMs = 1_750_000_000_000L
        var bootCount = 1
        private var state = LockoutState(lastBootCount = bootCount, lastObservedElapsedMs = elapsedMs)
        override suspend fun getLockoutState(): LockoutState = state
        override suspend fun saveLockoutState(state: LockoutState) { this.state = state }
        override fun currentElapsedRealtimeMs(): Long = elapsedMs
        override fun currentEpochMs(): Long = epochMs
        override fun currentBootCount(): Int = bootCount
    }

    private class FakeSettingsRepository : SecuritySettingsRepository {
        private val flow = MutableStateFlow(VaultSecuritySettings())
        override fun observeSettings(): Flow<VaultSecuritySettings> = flow
        override suspend fun getSettings(): VaultSecuritySettings = flow.value
        override suspend fun updateSettings(transform: (VaultSecuritySettings) -> VaultSecuritySettings) {
            flow.value = transform(flow.value)
        }
    }

    private class FakeBiometricGateway : BiometricKeystoreGateway {
        override fun isStrongBiometricAvailable(): Boolean = false
        override fun prepareEnrollmentCipher(): Pair<HardwareBackingTier, Cipher> =
            throw UnsupportedOperationException()
        override fun prepareUnlockCipher(iv: ByteArray): Cipher =
            throw UnsupportedOperationException()
        override fun clearBiometricKey() = Unit
    }
}
