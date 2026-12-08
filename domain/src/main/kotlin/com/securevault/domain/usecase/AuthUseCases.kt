package com.securevault.domain.usecase

import com.securevault.core.crypto.HardwareBackingTier
import com.securevault.core.crypto.InvalidPassphraseException
import com.securevault.core.crypto.KeyHierarchyManager
import com.securevault.core.crypto.KeystoreInvalidatedException
import com.securevault.core.crypto.LockoutPolicy
import com.securevault.core.crypto.LockoutState
import com.securevault.core.crypto.PasswordStrengthEvaluator
import com.securevault.core.crypto.RecoveryKeyGenerator
import com.securevault.core.crypto.SecretChars
import com.securevault.core.crypto.SecureMemory
import com.securevault.core.crypto.VaultMasterKey
import com.securevault.domain.repository.BiometricKeystoreGateway
import com.securevault.domain.repository.KeyHeaderRepository
import com.securevault.domain.repository.LockoutRepository
import com.securevault.domain.repository.SecuritySettingsRepository
import com.securevault.domain.session.VaultSessionManager
import javax.crypto.Cipher
import javax.inject.Inject

sealed interface UnlockOutcome {
    data object Success : UnlockOutcome
    data class WrongCredentials(
        val lockoutState: LockoutState,
        val remainingLockoutMs: Long
    ) : UnlockOutcome
    data class LockedOut(val remainingLockoutMs: Long) : UnlockOutcome
    data object VaultWipedAfterFailures : UnlockOutcome
    data object BiometricInvalidated : UnlockOutcome
    data object BiometricRequiresPassword : UnlockOutcome
}

class InitializeVaultUseCase @Inject constructor(
    private val keyHeaderRepository: KeyHeaderRepository,
    private val lockoutRepository: LockoutRepository,
    private val settingsRepository: SecuritySettingsRepository,
    private val keyHierarchyManager: KeyHierarchyManager,
    private val sessionManager: VaultSessionManager
) {
    /**
     * Generates a 32-character Recovery Key inside [SecretChars] for one-time display.
     */
    fun generateRecoveryKey(): SecretChars = RecoveryKeyGenerator.generate()

    suspend operator fun invoke(
        masterPassword: SecretChars,
        confirmPassword: SecretChars,
        recoveryKey: SecretChars
    ): Result<Unit> {
        val assessment = masterPassword.useChars { PasswordStrengthEvaluator.evaluate(it) }
        if (!assessment.meetsMinimumPolicy) {
            return Result.failure(IllegalArgumentException(assessment.rejectionReason ?: "Password too weak"))
        }

        val matches = masterPassword.useChars { p ->
            confirmPassword.useChars { c ->
                SecureMemory.constantTimeEquals(p, c)
            }
        }
        if (!matches) {
            return Result.failure(IllegalArgumentException("Passwords do not match."))
        }

        val (header, vmk) = keyHierarchyManager.createNewVault(masterPassword, recoveryKey)
        return try {
            keyHeaderRepository.saveHeader(header)
            val nowElapsed = lockoutRepository.currentElapsedRealtimeMs()
            val nowEpoch = lockoutRepository.currentEpochMs()
            val bootCount = lockoutRepository.currentBootCount()
            val initialLockout = LockoutPolicy.recordPasswordSuccess(
                LockoutState(),
                nowElapsedMs = nowElapsed,
                nowEpochMs = nowEpoch,
                currentBootCount = bootCount
            )
            lockoutRepository.saveLockoutState(initialLockout)
            settingsRepository.updateSettings { it.copy(biometricEnabled = false) }
            sessionManager.openSession(
                vaultId = header.vaultId,
                vmk = vmk,
                unlockedAtElapsedMs = nowElapsed,
                unlockedViaBiometric = false
            )
            Result.success(Unit)
        } catch (t: Throwable) {
            vmk.close()
            Result.failure(t)
        }
    }
}

class UnlockWithPasswordUseCase @Inject constructor(
    private val keyHeaderRepository: KeyHeaderRepository,
    private val lockoutRepository: LockoutRepository,
    private val biometricGateway: BiometricKeystoreGateway,
    private val keyHierarchyManager: KeyHierarchyManager,
    private val sessionManager: VaultSessionManager
) {
    suspend operator fun invoke(password: SecretChars): UnlockOutcome {
        val nowElapsed = lockoutRepository.currentElapsedRealtimeMs()
        val nowEpoch = lockoutRepository.currentEpochMs()
        val bootCount = lockoutRepository.currentBootCount()

        val currentLockout = LockoutPolicy.normalizeForClockAndBoot(
            lockoutRepository.getLockoutState(),
            nowElapsed,
            bootCount
        )
        lockoutRepository.saveLockoutState(currentLockout)

        val remaining = currentLockout.remainingLockoutMs(nowElapsed, bootCount)
        if (remaining > 0L) {
            return UnlockOutcome.LockedOut(remaining)
        }

        val header = keyHeaderRepository.loadHeader()
            ?: return UnlockOutcome.WrongCredentials(currentLockout, 0L)

        return try {
            val vmk = keyHierarchyManager.unlockWithPassword(header, password)
            val resetState = LockoutPolicy.recordPasswordSuccess(
                currentLockout,
                nowElapsedMs = nowElapsed,
                nowEpochMs = nowEpoch,
                currentBootCount = bootCount
            )
            lockoutRepository.saveLockoutState(resetState)
            sessionManager.openSession(
                vaultId = header.vaultId,
                vmk = vmk,
                unlockedAtElapsedMs = nowElapsed,
                unlockedViaBiometric = false
            )
            UnlockOutcome.Success
        } catch (_: InvalidPassphraseException) {
            val updated = LockoutPolicy.recordPasswordFailure(currentLockout, nowElapsed, bootCount)
            lockoutRepository.saveLockoutState(updated)
            if (updated.shouldWipeVault()) {
                sessionManager.lockVault()
                biometricGateway.clearBiometricKey()
                keyHeaderRepository.deleteAllVaultDataForWipe()
                sessionManager.setUninitialized()
                UnlockOutcome.VaultWipedAfterFailures
            } else {
                UnlockOutcome.WrongCredentials(
                    lockoutState = updated,
                    remainingLockoutMs = updated.remainingLockoutMs(nowElapsed, bootCount)
                )
            }
        }
    }
}

class UnlockWithRecoveryKeyUseCase @Inject constructor(
    private val keyHeaderRepository: KeyHeaderRepository,
    private val lockoutRepository: LockoutRepository,
    private val keyHierarchyManager: KeyHierarchyManager,
    private val sessionManager: VaultSessionManager
) {
    suspend operator fun invoke(
        rawRecoveryInput: CharArray,
        newPassword: SecretChars,
        confirmPassword: SecretChars
    ): Result<Unit> {
        val normalizedRecovery = RecoveryKeyGenerator.normalizeAndValidate(rawRecoveryInput)
            ?: return Result.failure(IllegalArgumentException("Invalid Recovery Key format or checksum."))

        return normalizedRecovery.use { rec ->
            val assessment = newPassword.useChars { PasswordStrengthEvaluator.evaluate(it) }
            if (!assessment.meetsMinimumPolicy) {
                return Result.failure(IllegalArgumentException(assessment.rejectionReason ?: "Password too weak"))
            }
            val matches = newPassword.useChars { p ->
                confirmPassword.useChars { c -> SecureMemory.constantTimeEquals(p, c) }
            }
            if (!matches) {
                return Result.failure(IllegalArgumentException("Passwords do not match."))
            }

            val header = keyHeaderRepository.loadHeader()
                ?: return Result.failure(IllegalStateException("Vault is not initialized."))

            val vmk: VaultMasterKey = try {
                keyHierarchyManager.unlockWithRecoveryKey(header, rec)
            } catch (_: InvalidPassphraseException) {
                return Result.failure(InvalidPassphraseException())
            }

            try {
                // Instant VMK re-wrapping under the new password without touching any files
                val rotatedHeader = keyHierarchyManager.rotatePassword(header, vmk, newPassword)
                    .let { keyHierarchyManager.disableBiometricSlot(it) }
                keyHeaderRepository.saveHeader(rotatedHeader)

                val nowElapsed = lockoutRepository.currentElapsedRealtimeMs()
                val nowEpoch = lockoutRepository.currentEpochMs()
                val bootCount = lockoutRepository.currentBootCount()
                val resetState = LockoutPolicy.recordPasswordSuccess(
                    lockoutRepository.getLockoutState(),
                    nowElapsedMs = nowElapsed,
                    nowEpochMs = nowEpoch,
                    currentBootCount = bootCount
                )
                lockoutRepository.saveLockoutState(resetState)
                sessionManager.openSession(
                    vaultId = rotatedHeader.vaultId,
                    vmk = vmk,
                    unlockedAtElapsedMs = nowElapsed,
                    unlockedViaBiometric = false
                )
                Result.success(Unit)
            } catch (t: Throwable) {
                vmk.close()
                Result.failure(t)
            }
        }
    }
}

class BiometricAuthUseCase @Inject constructor(
    private val keyHeaderRepository: KeyHeaderRepository,
    private val lockoutRepository: LockoutRepository,
    private val settingsRepository: SecuritySettingsRepository,
    private val biometricGateway: BiometricKeystoreGateway,
    private val keyHierarchyManager: KeyHierarchyManager,
    private val sessionManager: VaultSessionManager
) {
    suspend fun canUseBiometricUnlock(): Boolean {
        if (!biometricGateway.isStrongBiometricAvailable()) return false
        val settings = settingsRepository.getSettings()
        if (!settings.biometricEnabled) return false
        val header = keyHeaderRepository.loadHeader() ?: return false
        if (header.biometricSlot == null) return false

        val nowElapsed = lockoutRepository.currentElapsedRealtimeMs()
        val nowEpoch = lockoutRepository.currentEpochMs()
        val bootCount = lockoutRepository.currentBootCount()
        val state = LockoutPolicy.normalizeForClockAndBoot(
            lockoutRepository.getLockoutState(),
            nowElapsed,
            bootCount
        )
        return LockoutPolicy.isBiometricUnlockPermitted(
            state = state,
            nowElapsedMs = nowElapsed,
            nowEpochMs = nowEpoch,
            currentBootCount = bootCount,
            maxBiometricIntervalHours = settings.biometricMaxAgeHours
        )
    }

    fun prepareEnrollmentCipher(): Result<Pair<HardwareBackingTier, Cipher>> =
        runCatching { biometricGateway.prepareEnrollmentCipher() }

    suspend fun completeEnrollment(authenticatedCipher: Cipher): Result<Unit> {
        val header = keyHeaderRepository.loadHeader()
            ?: return Result.failure(IllegalStateException("Vault not initialized"))
        return runCatching {
            val updatedHeader = sessionManager.withUnlockedVmk { _, vmk ->
                keyHierarchyManager.enableBiometricSlot(header, vmk, authenticatedCipher)
            }
            keyHeaderRepository.saveHeader(updatedHeader)
            settingsRepository.updateSettings { it.copy(biometricEnabled = true) }
        }
    }

    suspend fun disableBiometricUnlock() {
        biometricGateway.clearBiometricKey()
        keyHeaderRepository.loadHeader()?.let { header ->
            keyHeaderRepository.saveHeader(keyHierarchyManager.disableBiometricSlot(header))
        }
        settingsRepository.updateSettings { it.copy(biometricEnabled = false) }
    }

    suspend fun prepareUnlockCipher(): Result<Cipher> {
        if (!canUseBiometricUnlock()) {
            return Result.failure(IllegalStateException("Biometric unlock requires password"))
        }
        val header = keyHeaderRepository.loadHeader()
            ?: return Result.failure(IllegalStateException("Vault not initialized"))
        val iv = header.biometricSlot?.iv
            ?: return Result.failure(IllegalStateException("Missing biometric IV"))

        return try {
            Result.success(biometricGateway.prepareUnlockCipher(iv))
        } catch (e: KeystoreInvalidatedException) {
            disableBiometricUnlock()
            Result.failure(e)
        } catch (t: Throwable) {
            Result.failure(t)
        }
    }

    suspend fun completeUnlock(authenticatedCipher: Cipher): UnlockOutcome {
        val header = keyHeaderRepository.loadHeader()
            ?: return UnlockOutcome.BiometricRequiresPassword
        val nowElapsed = lockoutRepository.currentElapsedRealtimeMs()
        val bootCount = lockoutRepository.currentBootCount()
        val state = lockoutRepository.getLockoutState()

        return try {
            val vmk = keyHierarchyManager.unlockWithBiometric(header, authenticatedCipher)
            val updated = state.copy(failedBiometricAttempts = 0)
            lockoutRepository.saveLockoutState(updated)
            sessionManager.openSession(
                vaultId = header.vaultId,
                vmk = vmk,
                unlockedAtElapsedMs = nowElapsed,
                unlockedViaBiometric = true
            )
            UnlockOutcome.Success
        } catch (_: KeystoreInvalidatedException) {
            disableBiometricUnlock()
            UnlockOutcome.BiometricInvalidated
        } catch (_: Exception) {
            val updated = LockoutPolicy.recordBiometricFailure(state, nowElapsed, bootCount)
            lockoutRepository.saveLockoutState(updated)
            if (updated.isBiometricLockedOut) UnlockOutcome.BiometricRequiresPassword
            else UnlockOutcome.WrongCredentials(updated, 0L)
        }
    }

    suspend fun recordBiometricFailure(): UnlockOutcome {
        val nowElapsed = lockoutRepository.currentElapsedRealtimeMs()
        val bootCount = lockoutRepository.currentBootCount()
        val updated = LockoutPolicy.recordBiometricFailure(
            lockoutRepository.getLockoutState(),
            nowElapsed,
            bootCount
        )
        lockoutRepository.saveLockoutState(updated)
        return if (updated.isBiometricLockedOut) {
            UnlockOutcome.BiometricRequiresPassword
        } else {
            UnlockOutcome.WrongCredentials(updated, 0L)
        }
    }
}
