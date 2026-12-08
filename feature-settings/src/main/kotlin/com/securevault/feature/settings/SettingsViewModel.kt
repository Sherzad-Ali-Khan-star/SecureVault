package com.securevault.feature.settings

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.securevault.core.crypto.RecoveryKeyGenerator
import com.securevault.core.crypto.SecretChars
import com.securevault.core.crypto.SecureMemory
import com.securevault.domain.model.DeviceSecurityPosture
import com.securevault.domain.model.VaultSecuritySettings
import com.securevault.domain.repository.BiometricKeystoreGateway
import com.securevault.domain.repository.DeviceIntegrityRepository
import com.securevault.domain.repository.SecuritySettingsRepository
import com.securevault.domain.usecase.BiometricAuthUseCase
import com.securevault.domain.usecase.RotateMasterPasswordUseCase
import com.securevault.domain.usecase.RotateRecoveryKeyUseCase
import com.securevault.domain.usecase.UpdateSecuritySettingsUseCase
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.crypto.Cipher
import javax.inject.Inject

data class SettingsUiState(
    val settings: VaultSecuritySettings = VaultSecuritySettings(),
    val strongBiometricAvailable: Boolean = false,
    val posture: DeviceSecurityPosture? = null,
    val newGroupedRecoveryChars: CharArray? = null,
    val isBusy: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

@HiltViewModel
class SettingsViewModel @Inject constructor(
    private val settingsRepository: SecuritySettingsRepository,
    private val biometricGateway: BiometricKeystoreGateway,
    private val biometricAuthUseCase: BiometricAuthUseCase,
    private val deviceIntegrityRepository: DeviceIntegrityRepository,
    private val rotatePasswordUseCase: RotateMasterPasswordUseCase,
    private val rotateRecoveryKeyUseCase: RotateRecoveryKeyUseCase,
    private val updateSettingsUseCase: UpdateSecuritySettingsUseCase
) : ViewModel() {

    private val _uiState = MutableStateFlow(SettingsUiState())
    val uiState: StateFlow<SettingsUiState> = _uiState.asStateFlow()

    private var currentPwdBuf: CharArray = CharArray(0)
    private var newPwdBuf: CharArray = CharArray(0)
    private var confirmPwdBuf: CharArray = CharArray(0)

    init {
        viewModelScope.launch {
            val strongBio = biometricGateway.isStrongBiometricAvailable()
            val posture = deviceIntegrityRepository.assessDeviceSecurityPosture()
            _uiState.update { it.copy(strongBiometricAvailable = strongBio, posture = posture) }
            settingsRepository.observeSettings().collect { settings ->
                _uiState.update { it.copy(settings = settings) }
            }
        }
    }

    fun onCurrentPwdChanged(chars: CharArray) {
        SecureMemory.wipe(currentPwdBuf); currentPwdBuf = chars
    }

    fun onNewPwdChanged(chars: CharArray) {
        SecureMemory.wipe(newPwdBuf); newPwdBuf = chars
    }

    fun onConfirmPwdChanged(chars: CharArray) {
        SecureMemory.wipe(confirmPwdBuf); confirmPwdBuf = chars
    }

    fun changePassword(onSuccess: () -> Unit) {
        _uiState.update { it.copy(isBusy = true, errorMessage = null, statusMessage = null) }
        viewModelScope.launch {
            val c = SecretChars.copyFrom(currentPwdBuf, wipeSource = true)
            val n = SecretChars.copyFrom(newPwdBuf, wipeSource = true)
            val cf = SecretChars.copyFrom(confirmPwdBuf, wipeSource = true)
            currentPwdBuf = CharArray(0); newPwdBuf = CharArray(0); confirmPwdBuf = CharArray(0)

            val res = withContext(Dispatchers.Default) {
                try {
                    rotatePasswordUseCase(c, n, cf)
                } finally {
                    c.close(); n.close(); cf.close()
                }
            }
            res.fold(
                onSuccess = {
                    _uiState.update {
                        it.copy(isBusy = false, statusMessage = "Master Password updated (VMK re-wrapped).")
                    }
                    onSuccess()
                },
                onFailure = { err ->
                    _uiState.update {
                        it.copy(isBusy = false, errorMessage = err.message ?: "Password change failed.")
                    }
                }
            )
        }
    }

    fun rotateRecoveryKey() {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            val candidate = rotateRecoveryKeyUseCase.generateCandidate()
            val res = withContext(Dispatchers.Default) {
                try {
                    rotateRecoveryKeyUseCase(candidate).map {
                        RecoveryKeyGenerator.formatGrouped(candidate).use { g ->
                            g.useChars { it.copyOf() }
                        }
                    }
                } finally {
                    candidate.close()
                }
            }
            res.fold(
                onSuccess = { grouped ->
                    _uiState.value.newGroupedRecoveryChars?.let(SecureMemory::wipe)
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            newGroupedRecoveryChars = grouped,
                            statusMessage = "New Recovery Key generated. Previous key is invalidated."
                        )
                    }
                },
                onFailure = { err ->
                    _uiState.update { it.copy(isBusy = false, errorMessage = err.message) }
                }
            )
        }
    }

    fun clearDisplayedRecoveryKey() {
        _uiState.value.newGroupedRecoveryChars?.let(SecureMemory::wipe)
        _uiState.update { it.copy(newGroupedRecoveryChars = null) }
    }

    fun prepareBiometricCipher(onReady: (Cipher) -> Unit) {
        biometricAuthUseCase.prepareEnrollmentCipher().fold(
            onSuccess = { (_, cipher) -> onReady(cipher) },
            onFailure = { _uiState.update { it.copy(errorMessage = "Hardware biometric key unavailable.") } }
        )
    }

    fun completeBiometricEnrollment(cipher: Cipher) {
        viewModelScope.launch {
            biometricAuthUseCase.completeEnrollment(cipher).onSuccess {
                _uiState.update { it.copy(statusMessage = "Strong biometric unlock enabled.") }
            }.onFailure {
                _uiState.update { it.copy(errorMessage = "Failed to bind biometric key.") }
            }
        }
    }

    fun disableBiometrics() {
        viewModelScope.launch {
            biometricAuthUseCase.disableBiometricUnlock()
            _uiState.update { it.copy(statusMessage = "Biometric unlock disabled.") }
        }
    }

    fun setAutoLockDelay(seconds: Int) = viewModelScope.launch {
        updateSettingsUseCase.updateAutoLockDelay(seconds)
    }

    fun setIdleTimeout(seconds: Int) = viewModelScope.launch {
        updateSettingsUseCase.updateIdleTimeout(seconds)
    }

    fun setTrashRetentionDays(days: Int) = viewModelScope.launch {
        updateSettingsUseCase.updateTrashRetentionDays(days)
    }

    fun setAutoWipeThreshold(threshold: Int) = viewModelScope.launch {
        updateSettingsUseCase.updateAutoWipeThreshold(threshold)
    }

    override fun onCleared() {
        super.onCleared()
        SecureMemory.wipe(currentPwdBuf)
        SecureMemory.wipe(newPwdBuf)
        SecureMemory.wipe(confirmPwdBuf)
        _uiState.value.newGroupedRecoveryChars?.let(SecureMemory::wipe)
    }
}
