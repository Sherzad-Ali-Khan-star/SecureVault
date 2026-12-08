package com.securevault.feature.auth

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.securevault.core.crypto.HardwareBackingTier
import com.securevault.core.crypto.KeystoreInvalidatedException
import com.securevault.core.crypto.PasswordAssessment
import com.securevault.core.crypto.PasswordStrengthEvaluator
import com.securevault.core.crypto.RecoveryKeyGenerator
import com.securevault.core.crypto.SecretChars
import com.securevault.core.crypto.SecureMemory
import com.securevault.domain.model.DeviceSecurityPosture
import com.securevault.domain.repository.BiometricKeystoreGateway
import com.securevault.domain.repository.DeviceIntegrityRepository
import com.securevault.domain.repository.KeyHeaderRepository
import com.securevault.domain.repository.LockoutRepository
import com.securevault.domain.session.VaultSessionManager
import com.securevault.domain.usecase.BiometricAuthUseCase
import com.securevault.domain.usecase.InitializeVaultUseCase
import com.securevault.domain.usecase.UnlockOutcome
import com.securevault.domain.usecase.UnlockWithPasswordUseCase
import com.securevault.domain.usecase.UnlockWithRecoveryKeyUseCase
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.crypto.Cipher
import javax.inject.Inject

enum class OnboardingStep {
    WELCOME,
    CREATE_PASSWORD,
    SHOW_RECOVERY_KEY,
    VERIFY_RECOVERY_KEY,
    OPTIONAL_BIOMETRIC
}

enum class AuthScreenMode {
    LOADING,
    ONBOARDING,
    LOCKED,
    RECOVERY_RESET
}

data class AuthUiState(
    val mode: AuthScreenMode = AuthScreenMode.LOADING,
    val onboardingStep: OnboardingStep = OnboardingStep.WELCOME,
    val securityPosture: DeviceSecurityPosture? = null,
    val passwordAssessment: PasswordAssessment? = null,
    val passwordsMatch: Boolean = false,
    val recoverySavedConfirmed: Boolean = false,
    val groupedRecoveryKeyChars: CharArray? = null,
    val strongBiometricAvailable: Boolean = false,
    val canOfferBiometricUnlock: Boolean = false,
    val biometricHardwareTier: HardwareBackingTier? = null,
    val remainingLockoutMs: Long = 0L,
    val failedAttempts: Int = 0,
    val isBusy: Boolean = false,
    val errorMessage: String? = null,
    val infoMessage: String? = null
)

@HiltViewModel
class AuthViewModel @Inject constructor(
    private val keyHeaderRepository: KeyHeaderRepository,
    private val lockoutRepository: LockoutRepository,
    private val biometricGateway: BiometricKeystoreGateway,
    private val deviceIntegrityRepository: DeviceIntegrityRepository,
    private val initializeVaultUseCase: InitializeVaultUseCase,
    private val unlockWithPasswordUseCase: UnlockWithPasswordUseCase,
    private val unlockWithRecoveryKeyUseCase: UnlockWithRecoveryKeyUseCase,
    private val biometricAuthUseCase: BiometricAuthUseCase,
    private val sessionManager: VaultSessionManager
) : ViewModel() {

    private val _uiState = MutableStateFlow(AuthUiState())
    val uiState: StateFlow<AuthUiState> = _uiState.asStateFlow()

    // Mutable wipeable buffers held strictly outside Compose snapshot String state
    private var primaryPasswordBuf: CharArray = CharArray(0)
    private var confirmPasswordBuf: CharArray = CharArray(0)
    private var generatedRecoverySecret: SecretChars? = null
    private var recoveryInputBuf: CharArray = CharArray(0)
    private var lockoutTickerJob: Job? = null

    init {
        refreshAuthState()
    }

    fun refreshAuthState() {
        viewModelScope.launch {
            val initialized = keyHeaderRepository.isVaultInitialized()
            val posture = deviceIntegrityRepository.assessDeviceSecurityPosture()
            val strongBio = biometricGateway.isStrongBiometricAvailable()

            if (!initialized) {
                sessionManager.setUninitialized()
                _uiState.update {
                    it.copy(
                        mode = AuthScreenMode.ONBOARDING,
                        onboardingStep = OnboardingStep.WELCOME,
                        securityPosture = posture,
                        strongBiometricAvailable = strongBio,
                        errorMessage = null
                    )
                }
            } else {
                val canBio = biometricAuthUseCase.canUseBiometricUnlock()
                val lockout = lockoutRepository.getLockoutState()
                val remaining = lockout.remainingLockoutMs(
                    lockoutRepository.currentElapsedRealtimeMs(),
                    lockoutRepository.currentBootCount()
                )
                _uiState.update {
                    it.copy(
                        mode = AuthScreenMode.LOCKED,
                        securityPosture = posture,
                        strongBiometricAvailable = strongBio,
                        canOfferBiometricUnlock = canBio,
                        remainingLockoutMs = remaining,
                        failedAttempts = lockout.failedPasswordAttempts,
                        errorMessage = null
                    )
                }
                if (remaining > 0L) {
                    startLockoutCountdown(remaining)
                }
            }
        }
    }

    fun advanceFromWelcome() {
        _uiState.update {
            it.copy(onboardingStep = OnboardingStep.CREATE_PASSWORD, errorMessage = null)
        }
    }

    fun onPrimaryPasswordChanged(newChars: CharArray) {
        SecureMemory.wipe(primaryPasswordBuf)
        primaryPasswordBuf = newChars
        val assessment = PasswordStrengthEvaluator.evaluate(primaryPasswordBuf)
        val match = primaryPasswordBuf.isNotEmpty() &&
            SecureMemory.constantTimeEquals(primaryPasswordBuf, confirmPasswordBuf)
        _uiState.update {
            it.copy(
                passwordAssessment = assessment,
                passwordsMatch = match,
                errorMessage = null
            )
        }
    }

    fun onConfirmPasswordChanged(newChars: CharArray) {
        SecureMemory.wipe(confirmPasswordBuf)
        confirmPasswordBuf = newChars
        val match = primaryPasswordBuf.isNotEmpty() &&
            SecureMemory.constantTimeEquals(primaryPasswordBuf, confirmPasswordBuf)
        _uiState.update {
            it.copy(passwordsMatch = match, errorMessage = null)
        }
    }

    fun proceedToRecoveryKeyStep() {
        val assessment = PasswordStrengthEvaluator.evaluate(primaryPasswordBuf)
        if (!assessment.meetsMinimumPolicy) {
            _uiState.update { it.copy(errorMessage = assessment.rejectionReason) }
            return
        }
        if (!SecureMemory.constantTimeEquals(primaryPasswordBuf, confirmPasswordBuf)) {
            _uiState.update { it.copy(errorMessage = "Passwords do not match.") }
            return
        }

        generatedRecoverySecret?.close()
        val secret = initializeVaultUseCase.generateRecoveryKey()
        generatedRecoverySecret = secret
        val groupedCopy = RecoveryKeyGenerator.formatGrouped(secret).use { grouped ->
            grouped.useChars { it.copyOf() }
        }
        _uiState.update {
            it.copy(
                onboardingStep = OnboardingStep.SHOW_RECOVERY_KEY,
                groupedRecoveryKeyChars = groupedCopy,
                recoverySavedConfirmed = false,
                errorMessage = null
            )
        }
    }

    fun setRecoverySavedConfirmed(confirmed: Boolean) {
        _uiState.update { it.copy(recoverySavedConfirmed = confirmed) }
    }

    fun proceedToRecoveryVerification() {
        if (!_uiState.value.recoverySavedConfirmed) {
            _uiState.update { it.copy(errorMessage = "Confirm that you have saved your Recovery Key.") }
            return
        }
        // Clear displayed copy from UI state before moving to verification screen
        _uiState.value.groupedRecoveryKeyChars?.let(SecureMemory::wipe)
        _uiState.update {
            it.copy(
                onboardingStep = OnboardingStep.VERIFY_RECOVERY_KEY,
                groupedRecoveryKeyChars = null,
                errorMessage = null
            )
        }
    }

    fun onRecoveryInputChanged(newChars: CharArray) {
        SecureMemory.wipe(recoveryInputBuf)
        recoveryInputBuf = newChars
        _uiState.update { it.copy(errorMessage = null) }
    }

    fun verifyRecoveryAndCreateVault(onCompletedWithoutBiometric: () -> Unit) {
        val expectedSecret = generatedRecoverySecret ?: return
        val normalizedInput = RecoveryKeyGenerator.normalizeAndValidate(recoveryInputBuf)
        if (normalizedInput == null) {
            _uiState.update {
                it.copy(errorMessage = "Invalid Recovery Key format or checksum. Check all 32 characters.")
            }
            return
        }

        val matches = normalizedInput.use { entered ->
            entered.useChars { e ->
                expectedSecret.useChars { expected ->
                    SecureMemory.constantTimeEquals(e, expected)
                }
            }
        }
        if (!matches) {
            _uiState.update {
                it.copy(errorMessage = "Entered Recovery Key does not match the generated key.")
            }
            return
        }

        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        viewModelScope.launch {
            val pwdSecret = SecretChars.copyFrom(primaryPasswordBuf, wipeSource = true)
            val confirmSecret = SecretChars.copyFrom(confirmPasswordBuf, wipeSource = true)
            primaryPasswordBuf = CharArray(0)
            confirmPasswordBuf = CharArray(0)
            SecureMemory.wipe(recoveryInputBuf)
            recoveryInputBuf = CharArray(0)

            val result = withContext(Dispatchers.Default) {
                try {
                    initializeVaultUseCase(pwdSecret, confirmSecret, expectedSecret)
                } finally {
                    pwdSecret.close()
                    confirmSecret.close()
                    expectedSecret.close()
                    generatedRecoverySecret = null
                }
            }

            result.fold(
                onSuccess = {
                    val strongBio = biometricGateway.isStrongBiometricAvailable()
                    if (strongBio) {
                        _uiState.update {
                            it.copy(
                                isBusy = false,
                                onboardingStep = OnboardingStep.OPTIONAL_BIOMETRIC,
                                strongBiometricAvailable = true
                            )
                        }
                    } else {
                        _uiState.update { it.copy(isBusy = false) }
                        onCompletedWithoutBiometric()
                    }
                },
                onFailure = { err ->
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            errorMessage = err.message ?: "Failed to initialize encrypted vault."
                        )
                    }
                }
            )
        }
    }

    fun prepareBiometricEnrollmentCipher(
        onCipherReady: (Cipher) -> Unit
    ) {
        biometricAuthUseCase.prepareEnrollmentCipher().fold(
            onSuccess = { (tier, cipher) ->
                _uiState.update { it.copy(biometricHardwareTier = tier, errorMessage = null) }
                onCipherReady(cipher)
            },
            onFailure = {
                _uiState.update { it.copy(errorMessage = "Hardware biometric key could not be initialized.") }
            }
        )
    }

    fun completeBiometricEnrollment(authenticatedCipher: Cipher, onFinished: () -> Unit) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true) }
            biometricAuthUseCase.completeEnrollment(authenticatedCipher).fold(
                onSuccess = {
                    _uiState.update { it.copy(isBusy = false) }
                    onFinished()
                },
                onFailure = {
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            errorMessage = "Biometric setup failed. You can enable it later in Settings."
                        )
                    }
                }
            )
        }
    }

    fun unlockWithPassword(onUnlocked: () -> Unit) {
        if (primaryPasswordBuf.isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Enter your Master Password.") }
            return
        }
        _uiState.update { it.copy(isBusy = true, errorMessage = null, infoMessage = null) }

        viewModelScope.launch {
            val pwdSecret = SecretChars.copyFrom(primaryPasswordBuf, wipeSource = false)
            val outcome = withContext(Dispatchers.Default) {
                try {
                    unlockWithPasswordUseCase(pwdSecret)
                } finally {
                    pwdSecret.close()
                }
            }

            when (outcome) {
                UnlockOutcome.Success -> {
                    wipeAllInputBuffers()
                    _uiState.update { it.copy(isBusy = false, failedAttempts = 0, remainingLockoutMs = 0L) }
                    onUnlocked()
                }
                is UnlockOutcome.WrongCredentials -> {
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            failedAttempts = outcome.lockoutState.failedPasswordAttempts,
                            remainingLockoutMs = outcome.remainingLockoutMs,
                            errorMessage = "Incorrect Master Password."
                        )
                    }
                    if (outcome.remainingLockoutMs > 0L) {
                        startLockoutCountdown(outcome.remainingLockoutMs)
                    }
                }
                is UnlockOutcome.LockedOut -> {
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            remainingLockoutMs = outcome.remainingLockoutMs,
                            errorMessage = "Too many failed attempts. Please wait."
                        )
                    }
                    startLockoutCountdown(outcome.remainingLockoutMs)
                }
                UnlockOutcome.VaultWipedAfterFailures -> {
                    wipeAllInputBuffers()
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            mode = AuthScreenMode.ONBOARDING,
                            onboardingStep = OnboardingStep.WELCOME,
                            infoMessage = "Vault was wiped after reaching the maximum failure threshold."
                        )
                    }
                }
                UnlockOutcome.BiometricInvalidated,
                UnlockOutcome.BiometricRequiresPassword -> {
                    _uiState.update { it.copy(isBusy = false) }
                }
            }
        }
    }

    fun prepareBiometricUnlockCipher(onCipherReady: (Cipher) -> Unit) {
        viewModelScope.launch {
            biometricAuthUseCase.prepareUnlockCipher().fold(
                onSuccess = onCipherReady,
                onFailure = { err ->
                    val message = if (err is KeystoreInvalidatedException) {
                        "Device biometrics changed. Please unlock with your Master Password to re-enroll."
                    } else {
                        "Master Password is required to unlock."
                    }
                    _uiState.update {
                        it.copy(
                            canOfferBiometricUnlock = false,
                            infoMessage = message
                        )
                    }
                }
            )
        }
    }

    fun completeBiometricUnlock(authenticatedCipher: Cipher, onUnlocked: () -> Unit) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            when (val outcome = biometricAuthUseCase.completeUnlock(authenticatedCipher)) {
                UnlockOutcome.Success -> {
                    wipeAllInputBuffers()
                    _uiState.update { it.copy(isBusy = false) }
                    onUnlocked()
                }
                UnlockOutcome.BiometricInvalidated -> {
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            canOfferBiometricUnlock = false,
                            infoMessage = "Biometric key invalidated due to enrollment change. Enter Master Password."
                        )
                    }
                }
                UnlockOutcome.BiometricRequiresPassword -> {
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            canOfferBiometricUnlock = false,
                            errorMessage = "Too many biometric failures. Master Password required."
                        )
                    }
                }
                is UnlockOutcome.WrongCredentials -> {
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            errorMessage = "Biometric verification failed (${outcome.lockoutState.failedBiometricAttempts}/5)."
                        )
                    }
                }
                else -> _uiState.update { it.copy(isBusy = false) }
            }
        }
    }

    fun onBiometricPromptFailedAttempt() {
        viewModelScope.launch {
            val outcome = biometricAuthUseCase.recordBiometricFailure()
            if (outcome == UnlockOutcome.BiometricRequiresPassword) {
                _uiState.update {
                    it.copy(
                        canOfferBiometricUnlock = false,
                        errorMessage = "Biometric unlock disabled after 5 failures. Enter Master Password."
                    )
                }
            }
        }
    }

    fun openRecoveryReset() {
        wipeAllInputBuffers()
        _uiState.update {
            it.copy(
                mode = AuthScreenMode.RECOVERY_RESET,
                passwordAssessment = null,
                passwordsMatch = false,
                errorMessage = null,
                infoMessage = null
            )
        }
    }

    fun cancelRecoveryReset() {
        wipeAllInputBuffers()
        refreshAuthState()
    }

    fun resetPasswordWithRecoveryKey(onUnlocked: () -> Unit) {
        _uiState.update { it.copy(isBusy = true, errorMessage = null) }
        viewModelScope.launch {
            val newPwd = SecretChars.copyFrom(primaryPasswordBuf, wipeSource = false)
            val confirmPwd = SecretChars.copyFrom(confirmPasswordBuf, wipeSource = false)
            val recoveryCopy = recoveryInputBuf.copyOf()

            val result = withContext(Dispatchers.Default) {
                try {
                    unlockWithRecoveryKeyUseCase(recoveryCopy, newPwd, confirmPwd)
                } finally {
                    newPwd.close()
                    confirmPwd.close()
                    SecureMemory.wipe(recoveryCopy)
                }
            }

            result.fold(
                onSuccess = {
                    wipeAllInputBuffers()
                    _uiState.update { it.copy(isBusy = false) }
                    onUnlocked()
                },
                onFailure = { err ->
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            errorMessage = err.message ?: "Recovery failed."
                        )
                    }
                }
            )
        }
    }

    private fun startLockoutCountdown(initialMs: Long) {
        lockoutTickerJob?.cancel()
        lockoutTickerJob = viewModelScope.launch {
            var remaining = initialMs
            while (remaining > 0L) {
                delay(1_000L)
                remaining = (remaining - 1_000L).coerceAtLeast(0L)
                _uiState.update { it.copy(remainingLockoutMs = remaining) }
            }
        }
    }

    private fun wipeAllInputBuffers() {
        SecureMemory.wipe(primaryPasswordBuf)
        primaryPasswordBuf = CharArray(0)
        SecureMemory.wipe(confirmPasswordBuf)
        confirmPasswordBuf = CharArray(0)
        SecureMemory.wipe(recoveryInputBuf)
        recoveryInputBuf = CharArray(0)
        _uiState.value.groupedRecoveryKeyChars?.let(SecureMemory::wipe)
        _uiState.update { it.copy(groupedRecoveryKeyChars = null) }
    }

    override fun onCleared() {
        super.onCleared()
        lockoutTickerJob?.cancel()
        generatedRecoverySecret?.close()
        generatedRecoverySecret = null
        wipeAllInputBuffers()
    }
}
