package com.securevault.feature.auth

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Fingerprint
import androidx.compose.material.icons.filled.Key
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.securevault.core.crypto.PasswordStrengthLevel
import com.securevault.feature.auth.components.HardenedPasswordField

@Composable
fun OnboardingFlowScreen(
    state: AuthUiState,
    viewModel: AuthViewModel,
    onSetupComplete: () -> Unit
) {
    Scaffold { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 24.dp, vertical = 16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            state.securityPosture?.let { posture ->
                if (posture.hasWarnings) {
                    SecurityPostureWarningCard(warnings = posture.warnings)
                }
            }

            when (state.onboardingStep) {
                OnboardingStep.WELCOME -> WelcomeStep(
                    hardwareBackingSummary = state.securityPosture?.hardwareBackingSummary ?: "Hardware Keystore",
                    onContinue = viewModel::advanceFromWelcome
                )
                OnboardingStep.CREATE_PASSWORD -> CreatePasswordStep(
                    state = state,
                    onPrimaryChanged = viewModel::onPrimaryPasswordChanged,
                    onConfirmChanged = viewModel::onConfirmPasswordChanged,
                    onNext = viewModel::proceedToRecoveryKeyStep
                )
                OnboardingStep.SHOW_RECOVERY_KEY -> ShowRecoveryKeyStep(
                    state = state,
                    onConfirmedChanged = viewModel::setRecoverySavedConfirmed,
                    onNext = viewModel::proceedToRecoveryVerification
                )
                OnboardingStep.VERIFY_RECOVERY_KEY -> VerifyRecoveryKeyStep(
                    state = state,
                    onRecoveryChanged = viewModel::onRecoveryInputChanged,
                    onVerifyAndCreate = {
                        viewModel.verifyRecoveryAndCreateVault(onCompletedWithoutBiometric = onSetupComplete)
                    }
                )
                OnboardingStep.OPTIONAL_BIOMETRIC -> OptionalBiometricStep(
                    state = state,
                    viewModel = viewModel,
                    onFinished = onSetupComplete
                )
            }
        }
    }
}

@Composable
private fun WelcomeStep(
    hardwareBackingSummary: String,
    onContinue: () -> Unit
) {
    Spacer(Modifier.height(16.dp))
    Icon(
        imageVector = Icons.Default.Shield,
        contentDescription = null,
        tint = MaterialTheme.colorScheme.primary
    )
    Text(
        text = "Welcome to SecureVault",
        style = MaterialTheme.typography.headlineMedium,
        fontWeight = FontWeight.Bold
    )
    Text(
        text = "Your private, strictly offline encrypted locker.",
        style = MaterialTheme.typography.titleMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant)
    ) {
        Column(
            modifier = Modifier.padding(16.dp),
            verticalArrangement = Arrangement.spacedBy(10.dp)
        ) {
            Text("Security Guarantees", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.SemiBold)
            Text("• Zero network access: no cloud sync, analytics, or internet permission.")
            Text("• Argon2id key derivation + AES-256-GCM streaming encryption (1 MB chunks).")
            Text("• Protected by $hardwareBackingSummary.")
            Text("• No backdoors: if both your Master Password and Recovery Key are lost, files cannot be recovered.")
        }
    }
    Spacer(Modifier.height(8.dp))
    Button(
        onClick = onContinue,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text("Create Master Password")
    }
}

@Composable
private fun CreatePasswordStep(
    state: AuthUiState,
    onPrimaryChanged: (CharArray) -> Unit,
    onConfirmChanged: (CharArray) -> Unit,
    onNext: () -> Unit
) {
    Icon(imageVector = Icons.Default.Lock, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
    Text("Set Master Password", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
    Text(
        text = "Minimum 10 characters. Suggestions, autofill, and clipboard copy are disabled on this field.",
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )

    HardenedPasswordField(
        label = "Master Password",
        onCharsChanged = onPrimaryChanged
    )

    state.passwordAssessment?.let { assessment ->
        val progress = (assessment.score / 100f).coerceIn(0f, 1f)
        val label = when (assessment.level) {
            PasswordStrengthLevel.TOO_SHORT -> "Too short (min 10 chars)"
            PasswordStrengthLevel.COMMON_OR_WEAK -> "Too weak or common"
            PasswordStrengthLevel.FAIR -> "Fair"
            PasswordStrengthLevel.STRONG -> "Strong"
            PasswordStrengthLevel.VERY_STRONG -> "Very Strong"
        }
        Column(verticalArrangement = Arrangement.spacedBy(4.dp)) {
            LinearProgressIndicator(progress = { progress }, modifier = Modifier.fillMaxWidth())
            Text(
                text = "Strength: $label (${assessment.estimatedEntropyBits.toInt()} bits est.)",
                style = MaterialTheme.typography.labelMedium
            )
            assessment.rejectionReason?.let { reason ->
                Text(text = reason, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
        }
    }

    HardenedPasswordField(
        label = "Confirm Master Password",
        onCharsChanged = onConfirmChanged,
        onImeDone = onNext
    )

    state.errorMessage?.let {
        Text(text = it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
    }

    val canProceed = state.passwordAssessment?.meetsMinimumPolicy == true && state.passwordsMatch
    Button(
        onClick = onNext,
        enabled = canProceed,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text("Continue to Recovery Key")
    }
}

@Composable
private fun ShowRecoveryKeyStep(
    state: AuthUiState,
    onConfirmedChanged: (Boolean) -> Unit,
    onNext: () -> Unit
) {
    Icon(imageVector = Icons.Default.Key, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
    Text("Save Your Recovery Key", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
    Text(
        text = "This 32-character key is shown ONCE. Without your Master Password or this key, your vault is permanently unrecoverable.",
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.error
    )

    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.surfaceVariant),
        modifier = Modifier.fillMaxWidth()
    ) {
        val groupedText = state.groupedRecoveryKeyChars?.concatToString() ?: ""
        Text(
            text = groupedText,
            fontFamily = FontFamily.Monospace,
            style = MaterialTheme.typography.titleMedium,
            fontWeight = FontWeight.Bold,
            modifier = Modifier.padding(16.dp)
        )
    }

    Row(
        verticalAlignment = Alignment.CenterVertically,
        modifier = Modifier.fillMaxWidth()
    ) {
        Checkbox(
            checked = state.recoverySavedConfirmed,
            onCheckedChange = onConfirmedChanged
        )
        Text(
            text = "I have securely recorded my Recovery Key offline.",
            style = MaterialTheme.typography.bodyMedium
        )
    }

    state.errorMessage?.let {
        Text(text = it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
    }

    Button(
        onClick = onNext,
        enabled = state.recoverySavedConfirmed,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text("Verify Recovery Key")
    }
}

@Composable
private fun VerifyRecoveryKeyStep(
    state: AuthUiState,
    onRecoveryChanged: (CharArray) -> Unit,
    onVerifyAndCreate: () -> Unit
) {
    Text("Confirm Recovery Key", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
    Text(
        text = "Re-enter the 32-character Recovery Key to confirm you stored it accurately before creating the encrypted vault.",
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )

    HardenedPasswordField(
        label = "Recovery Key (hyphens optional)",
        enabled = !state.isBusy,
        allowPaste = true,
        onCharsChanged = onRecoveryChanged,
        onImeDone = onVerifyAndCreate
    )

    state.errorMessage?.let {
        Text(text = it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
    }

    Button(
        onClick = onVerifyAndCreate,
        enabled = !state.isBusy,
        modifier = Modifier.fillMaxWidth()
    ) {
        if (state.isBusy) {
            CircularProgressIndicator(modifier = Modifier.height(20.dp))
        } else {
            Text("Initialize Encrypted Vault")
        }
    }
}

@Composable
private fun OptionalBiometricStep(
    state: AuthUiState,
    viewModel: AuthViewModel,
    onFinished: () -> Unit
) {
    val context = LocalContext.current
    val activity = context as? FragmentActivity

    Icon(imageVector = Icons.Default.Fingerprint, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
    Text("Enable Strong Biometric Unlock?", style = MaterialTheme.typography.headlineSmall, fontWeight = FontWeight.Bold)
    Text(
        text = "Optional: Protect a hardware-bound vault key with Class 3 (Strong) biometrics. Password is still required after reboot or new biometric enrollment.",
        style = MaterialTheme.typography.bodyMedium,
        color = MaterialTheme.colorScheme.onSurfaceVariant
    )

    state.errorMessage?.let {
        Text(text = it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
    }

    Button(
        onClick = {
            if (activity == null) return@Button
            viewModel.prepareBiometricEnrollmentCipher { cipher ->
                val executor = ContextCompat.getMainExecutor(activity)
                val prompt = BiometricPrompt(
                    activity,
                    executor,
                    object : BiometricPrompt.AuthenticationCallback() {
                        override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                            val authedCipher = result.cryptoObject?.cipher ?: return
                            viewModel.completeBiometricEnrollment(authedCipher, onFinished)
                        }
                    }
                )
                val info = BiometricPrompt.PromptInfo.Builder()
                    .setTitle("Bind Strong Biometric to Vault")
                    .setSubtitle("Authenticate to seal the vault key in hardware Keystore")
                    .setNegativeButtonText("Cancel")
                    .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                    .build()
                prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
            }
        },
        enabled = !state.isBusy,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text("Enable Biometric Unlock")
    }

    OutlinedButton(
        onClick = onFinished,
        enabled = !state.isBusy,
        modifier = Modifier.fillMaxWidth()
    ) {
        Text("Skip for Now")
    }
}

@Composable
fun SecurityPostureWarningCard(warnings: List<String>) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.errorContainer),
        modifier = Modifier.fillMaxWidth()
    ) {
        Column(
            modifier = Modifier.padding(14.dp),
            verticalArrangement = Arrangement.spacedBy(6.dp)
        ) {
            Row(verticalAlignment = Alignment.CenterVertically, horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                Icon(Icons.Default.Warning, contentDescription = null, tint = MaterialTheme.colorScheme.onErrorContainer)
                Text(
                    text = "Device Security Warning",
                    style = MaterialTheme.typography.titleSmall,
                    fontWeight = FontWeight.Bold,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
            }
            warnings.forEach { warning ->
                Text(
                    text = "• $warning",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onErrorContainer
                )
            }
        }
    }
}
