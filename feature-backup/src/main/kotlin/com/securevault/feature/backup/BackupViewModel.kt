package com.securevault.feature.backup

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.securevault.core.crypto.PasswordStrengthEvaluator
import com.securevault.core.crypto.SecretChars
import com.securevault.core.crypto.SecureMemory
import com.securevault.domain.repository.VaultMediaAndBackupRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

data class BackupUiState(
    val isBusy: Boolean = false,
    val pendingRestoreUri: Uri? = null,
    val confirmOverwriteVisible: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

@HiltViewModel
class BackupViewModel @Inject constructor(
    private val mediaAndBackupRepository: VaultMediaAndBackupRepository
) : ViewModel() {

    private val _uiState = MutableStateFlow(BackupUiState())
    val uiState: StateFlow<BackupUiState> = _uiState.asStateFlow()

    private var backupPassBuf: CharArray = CharArray(0)
    private var confirmBackupPassBuf: CharArray = CharArray(0)
    private var restorePassBuf: CharArray = CharArray(0)

    fun onBackupPassChanged(chars: CharArray) {
        SecureMemory.wipe(backupPassBuf)
        backupPassBuf = chars
        _uiState.update { it.copy(errorMessage = null) }
    }

    fun onConfirmBackupPassChanged(chars: CharArray) {
        SecureMemory.wipe(confirmBackupPassBuf)
        confirmBackupPassBuf = chars
        _uiState.update { it.copy(errorMessage = null) }
    }

    fun onRestorePassChanged(chars: CharArray) {
        SecureMemory.wipe(restorePassBuf)
        restorePassBuf = chars
        _uiState.update { it.copy(errorMessage = null) }
    }

    fun exportBackup(destinationUri: Uri) {
        val assessment = PasswordStrengthEvaluator.evaluate(backupPassBuf)
        if (!assessment.meetsMinimumPolicy) {
            _uiState.update { it.copy(errorMessage = assessment.rejectionReason) }
            return
        }
        if (!SecureMemory.constantTimeEquals(backupPassBuf, confirmBackupPassBuf)) {
            _uiState.update { it.copy(errorMessage = "Backup passphrases do not match.") }
            return
        }

        _uiState.update { it.copy(isBusy = true, errorMessage = null, statusMessage = null) }
        viewModelScope.launch {
            val secretPass = SecretChars.copyFrom(backupPassBuf, wipeSource = true)
            SecureMemory.wipe(confirmBackupPassBuf)
            backupPassBuf = CharArray(0)
            confirmBackupPassBuf = CharArray(0)

            val result = withContext(Dispatchers.IO) {
                try {
                    runCatching {
                        mediaAndBackupRepository.exportAuthenticatedBackup(destinationUri, secretPass)
                    }
                } finally {
                    secretPass.close()
                }
            }

            result.fold(
                onSuccess = {
                    _uiState.update {
                        it.copy(isBusy = false, statusMessage = "Authenticated offline backup saved.")
                    }
                },
                onFailure = { err ->
                    _uiState.update {
                        it.copy(isBusy = false, errorMessage = err.message ?: "Backup export failed.")
                    }
                }
            )
        }
    }

    fun stageRestoreUri(uri: Uri) {
        _uiState.update {
            it.copy(pendingRestoreUri = uri, confirmOverwriteVisible = true, errorMessage = null)
        }
    }

    fun dismissRestoreConfirmation() {
        SecureMemory.wipe(restorePassBuf)
        restorePassBuf = CharArray(0)
        _uiState.update { it.copy(pendingRestoreUri = null, confirmOverwriteVisible = false) }
    }

    fun confirmAndRestore() {
        val uri = _uiState.value.pendingRestoreUri ?: return
        if (restorePassBuf.isEmpty()) {
            _uiState.update { it.copy(errorMessage = "Enter the backup passphrase.") }
            return
        }

        _uiState.update {
            it.copy(isBusy = true, confirmOverwriteVisible = false, errorMessage = null)
        }
        viewModelScope.launch {
            val secretPass = SecretChars.copyFrom(restorePassBuf, wipeSource = true)
            restorePassBuf = CharArray(0)

            val result = withContext(Dispatchers.IO) {
                try {
                    runCatching {
                        mediaAndBackupRepository.restoreAuthenticatedBackup(uri, secretPass)
                    }
                } finally {
                    secretPass.close()
                }
            }

            result.fold(
                onSuccess = {
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            pendingRestoreUri = null,
                            statusMessage = "Backup verified and restored."
                        )
                    }
                },
                onFailure = { err ->
                    _uiState.update {
                        it.copy(
                            isBusy = false,
                            pendingRestoreUri = null,
                            errorMessage = err.message ?: "Backup verification failed; existing vault untouched."
                        )
                    }
                }
            )
        }
    }

    override fun onCleared() {
        super.onCleared()
        SecureMemory.wipe(backupPassBuf)
        SecureMemory.wipe(confirmBackupPassBuf)
        SecureMemory.wipe(restorePassBuf)
    }
}
