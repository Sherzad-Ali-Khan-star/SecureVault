package com.securevault.feature.auth

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.securevault.core.crypto.PasswordStrengthLevel
import com.securevault.feature.auth.components.HardenedPasswordField

@Composable
fun UnlockVaultScreen(
    state: AuthUiState,
    viewModel: AuthViewModel,
    onUnlocked: () -> Unit
) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity
    val lockedOut = state.remainingLockoutMs > 0L

    Scaffold { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 24.dp, vertical = 20.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            state.securityPosture?.let { posture ->
                if (posture.hasWarnings) {
                    SecurityPostureWarningCard(warnings = posture.warnings)
                }
            }

            Spacer(Modifier.height(12.dp))
            Icon(
                imageVector = Icons.Default.Lock,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary
            )
            Text(
                text = "Unlock SecureVault",
                style = MaterialTheme.typography.headlineMedium,
                fontWeight = FontWeight.Bold
            )

            if (lockedOut) {
                val secs = (state.remainingLockoutMs / 1000L).coerceAtLeast(1L)
                Text(
                    text = "Vault locked due to failed attempts. Try again in ${secs}s.",
                    color = MaterialTheme.colorScheme.error,
                    style = MaterialTheme.typography.bodyMedium,
                    fontWeight = FontWeight.SemiBold
                )
            }

            state.infoMessage?.let {
                Text(text = it, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodyMedium)
            }

            HardenedPasswordField(
                label = "Master Password",
                enabled = !state.isBusy && !lockedOut,
                onCharsChanged = viewModel::onPrimaryPasswordChanged,
                onImeDone = { viewModel.unlockWithPassword(onUnlocked) }
            )

            state.errorMessage?.let {
                Text(text = it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }

            Button(
                onClick = { viewModel.unlockWithPassword(onUnlocked) },
                enabled = !state.isBusy && !lockedOut,
                modifier = Modifier.fillMaxWidth()
            ) {
                if (state.isBusy) {
                    CircularProgressIndicator(modifier = Modifier.height(20.dp))
                } else {
                    Text("Unlock")
                }
            }

            if (state.canOfferBiometricUnlock && !lockedOut && activity != null) {
                OutlinedButton(
                    onClick = {
                        viewModel.prepareBiometricUnlockCipher { cipher ->
                            val executor = ContextCompat.getMainExecutor(activity)
                            val prompt = BiometricPrompt(
                                activity,
                                executor,
                                object : BiometricPrompt.AuthenticationCallback() {
                                    override fun onAuthenticationSucceeded(
                                        result: BiometricPrompt.AuthenticationResult
                                    ) {
                                        val authedCipher = result.cryptoObject?.cipher ?: return
                                        viewModel.completeBiometricUnlock(authedCipher, onUnlocked)
                                    }

                                    override fun onAuthenticationFailed() {
                                        viewModel.onBiometricPromptFailedAttempt()
                                    }
                                }
                            )
                            val info = BiometricPrompt.PromptInfo.Builder()
                                .setTitle("Unlock SecureVault")
                                .setSubtitle("Verify your strong biometric credential")
                                .setNegativeButtonText("Use Password")
                                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                                .build()
                            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
                        }
                    },
                    enabled = !state.isBusy,
                    modifier = Modifier.fillMaxWidth()
                ) {
                    Icon(Icons.Default.Fingerprint, contentDescription = null)
                    Text("  Unlock with Biometrics")
                }
            }

            TextButton(
                onClick = viewModel::openRecoveryReset,
                enabled = !state.isBusy,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Forgot Master Password? Use Recovery Key")
            }
        }
    }
}

@Composable
fun RecoveryResetScreen(
    state: AuthUiState,
    viewModel: AuthViewModel,
    onUnlocked: () -> Unit
) {
    Scaffold { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 24.dp, vertical = 20.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            Text(
                text = "Recover Vault Access",
                style = MaterialTheme.typography.headlineSmall,
                fontWeight = FontWeight.Bold
            )
            Text(
                text = "Enter your 32-character Recovery Key and choose a new Master Password. Your encrypted files will remain intact.",
                style = MaterialTheme.typography.bodyMedium,
                color = MaterialTheme.colorScheme.onSurfaceVariant
            )

            HardenedPasswordField(
                label = "32-Character Recovery Key",
                enabled = !state.isBusy,
                allowPaste = true,
                onCharsChanged = viewModel::onRecoveryInputChanged
            )

            HardenedPasswordField(
                label = "New Master Password (min 10 chars)",
                enabled = !state.isBusy,
                onCharsChanged = viewModel::onPrimaryPasswordChanged
            )

            state.passwordAssessment?.let { assessment ->
                if (!assessment.meetsMinimumPolicy || assessment.level == PasswordStrengthLevel.TOO_SHORT) {
                    assessment.rejectionReason?.let {
                        Text(text = it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }

            HardenedPasswordField(
                label = "Confirm New Master Password",
                enabled = !state.isBusy,
                onCharsChanged = viewModel::onConfirmPasswordChanged,
                onImeDone = { viewModel.resetPasswordWithRecoveryKey(onUnlocked) }
            )

            state.errorMessage?.let {
                Text(text = it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }

            Button(
                onClick = { viewModel.resetPasswordWithRecoveryKey(onUnlocked) },
                enabled = !state.isBusy &&
                    state.passwordAssessment?.meetsMinimumPolicy == true &&
                    state.passwordsMatch,
                modifier = Modifier.fillMaxWidth()
            ) {
                if (state.isBusy) {
                    CircularProgressIndicator(modifier = Modifier.height(20.dp))
                } else {
                    Text("Reset Password & Unlock")
                }
            }

            OutlinedButton(
                onClick = viewModel::cancelRecoveryReset,
                enabled = !state.isBusy,
                modifier = Modifier.fillMaxWidth()
            ) {
                Text("Back to Unlock")
            }
        }
    }
}
