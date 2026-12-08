package com.securevault.domain.usecase

import com.securevault.core.crypto.KeyHierarchyManager
import com.securevault.core.crypto.PasswordStrengthEvaluator
import com.securevault.core.crypto.RecoveryKeyGenerator
import com.securevault.core.crypto.SecretChars
import com.securevault.core.crypto.SecureMemory
import com.securevault.domain.repository.KeyHeaderRepository
import com.securevault.domain.repository.SecuritySettingsRepository
import com.securevault.domain.session.VaultSessionManager
import javax.inject.Inject

class RotateMasterPasswordUseCase @Inject constructor(
    private val keyHeaderRepository: KeyHeaderRepository,
    private val sessionManager: VaultSessionManager,
    private val keyHierarchyManager: KeyHierarchyManager
) {
    suspend operator fun invoke(
        currentPassword: SecretChars,
        newPassword: SecretChars,
        confirmNewPassword: SecretChars
    ): Result<Unit> {
        val assessment = newPassword.useChars { PasswordStrengthEvaluator.evaluate(it) }
        if (!assessment.meetsMinimumPolicy) {
            return Result.failure(IllegalArgumentException(assessment.rejectionReason ?: "Password too weak"))
        }
        val matches = newPassword.useChars { p ->
            confirmNewPassword.useChars { c -> SecureMemory.constantTimeEquals(p, c) }
        }
        if (!matches) {
            return Result.failure(IllegalArgumentException("New passwords do not match."))
        }

        val header = keyHeaderRepository.loadHeader()
            ?: return Result.failure(IllegalStateException("Vault header missing."))

        return runCatching {
            // Re-verify current password before rotating
            keyHierarchyManager.unlockWithPassword(header, currentPassword).close()

            val rotated = sessionManager.withUnlockedVmk { _, vmk ->
                keyHierarchyManager.rotatePassword(header, vmk, newPassword)
            }
            keyHeaderRepository.saveHeader(rotated)
        }
    }
}

class RotateRecoveryKeyUseCase @Inject constructor(
    private val keyHeaderRepository: KeyHeaderRepository,
    private val sessionManager: VaultSessionManager,
    private val keyHierarchyManager: KeyHierarchyManager
) {
    fun generateCandidate(): SecretChars = RecoveryKeyGenerator.generate()

    suspend operator fun invoke(newRecoveryKey: SecretChars): Result<Unit> {
        val header = keyHeaderRepository.loadHeader()
            ?: return Result.failure(IllegalStateException("Vault header missing."))
        return runCatching {
            val rotated = sessionManager.withUnlockedVmk { _, vmk ->
                keyHierarchyManager.rotateRecoveryKey(header, vmk, newRecoveryKey)
            }
            keyHeaderRepository.saveHeader(rotated)
        }
    }
}

class UpdateSecuritySettingsUseCase @Inject constructor(
    private val settingsRepository: SecuritySettingsRepository,
    private val lockoutRepository: com.securevault.domain.repository.LockoutRepository
) {
    suspend fun updateAutoLockDelay(seconds: Int) {
        settingsRepository.updateSettings { it.copy(autoLockDelaySeconds = seconds.coerceIn(0, 300)) }
    }

    suspend fun updateIdleTimeout(seconds: Int) {
        settingsRepository.updateSettings { it.copy(idleTimeoutSeconds = seconds.coerceIn(30, 1800)) }
    }

    suspend fun updateBiometricMaxAge(hours: Int) {
        settingsRepository.updateSettings { it.copy(biometricMaxAgeHours = hours.coerceIn(1, 168)) }
    }

    suspend fun updateTrashRetentionDays(days: Int) {
        settingsRepository.updateSettings { it.copy(trashRetentionDays = days.coerceIn(1, 365)) }
    }

    suspend fun updateAutoWipeThreshold(threshold: Int) {
        val bounded = if (threshold <= 0) 0 else threshold.coerceIn(5, 30)
        settingsRepository.updateSettings { it.copy(autoWipeThreshold = bounded) }
        val state = lockoutRepository.getLockoutState().copy(autoWipeThreshold = bounded)
        lockoutRepository.saveLockoutState(state)
    }
}
