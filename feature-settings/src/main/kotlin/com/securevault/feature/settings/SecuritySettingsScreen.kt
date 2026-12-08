package com.securevault.feature.settings

import androidx.biometric.BiometricManager
import androidx.biometric.BiometricPrompt
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.FilterChip
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.securevault.feature.auth.SecurityPostureWarningCard
import com.securevault.feature.auth.components.HardenedPasswordField

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SecuritySettingsScreen(
    onBack: () -> Unit,
    viewModel: SettingsViewModel = hiltViewModel()
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current
    val activity = context as? FragmentActivity

    var showChangePasswordDialog by remember { mutableStateOf(false) }
    var showAutoWipeConfirmDialog by remember { mutableStateOf(false) }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Security Settings") },
                navigationIcon = {
                    IconButton(onClick = onBack) {
                        Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back")
                    }
                }
            )
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(16.dp)
                .verticalScroll(rememberScrollState()),
            verticalArrangement = Arrangement.spacedBy(16.dp)
        ) {
            state.posture?.let { posture ->
                if (posture.hasWarnings) {
                    SecurityPostureWarningCard(warnings = posture.warnings)
                }
                Card(modifier = Modifier.fillMaxWidth()) {
                    Column(Modifier.padding(14.dp), verticalArrangement = Arrangement.spacedBy(4.dp)) {
                        Text("Hardware Backing", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                        Text(posture.hardwareBackingSummary, style = MaterialTheme.typography.bodySmall)
                    }
                }
            }

            state.errorMessage?.let { Text(it, color = MaterialTheme.colorScheme.error) }
            state.statusMessage?.let { Text(it, color = MaterialTheme.colorScheme.primary) }

            // Credentials & Key Rotation
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Credentials & Keys", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Button(onClick = { showChangePasswordDialog = true }, modifier = Modifier.fillMaxWidth()) {
                        Text("Change Master Password (Instant Re-wrap)")
                    }
                    OutlinedButton(onClick = viewModel::rotateRecoveryKey, modifier = Modifier.fillMaxWidth()) {
                        Text("Rotate Recovery Key")
                    }
                    if (state.strongBiometricAvailable && activity != null) {
                        Row(
                            verticalAlignment = Alignment.CenterVertically,
                            modifier = Modifier.fillMaxWidth()
                        ) {
                            Text("Strong Biometric Unlock", modifier = Modifier.weight(1f))
                            Switch(
                                checked = state.settings.biometricEnabled,
                                onCheckedChange = { enable ->
                                    if (!enable) {
                                        viewModel.disableBiometrics()
                                    } else {
                                        viewModel.prepareBiometricCipher { cipher ->
                                            val prompt = BiometricPrompt(
                                                activity,
                                                ContextCompat.getMainExecutor(activity),
                                                object : BiometricPrompt.AuthenticationCallback() {
                                                    override fun onAuthenticationSucceeded(
                                                        result: BiometricPrompt.AuthenticationResult
                                                    ) {
                                                        result.cryptoObject?.cipher?.let(viewModel::completeBiometricEnrollment)
                                                    }
                                                }
                                            )
                                            val info = BiometricPrompt.PromptInfo.Builder()
                                                .setTitle("Enable Biometric Unlock")
                                                .setNegativeButtonText("Cancel")
                                                .setAllowedAuthenticators(BiometricManager.Authenticators.BIOMETRIC_STRONG)
                                                .build()
                                            prompt.authenticate(info, BiometricPrompt.CryptoObject(cipher))
                                        }
                                    }
                                }
                            )
                        }
                    }
                }
            }

            // Auto-lock & Retention
            Card(modifier = Modifier.fillMaxWidth()) {
                Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text("Auto-Lock Delay on Background", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(0 to "Immediate", 15 to "15s", 60 to "1m").forEach { (sec, label) ->
                            FilterChip(
                                selected = state.settings.autoLockDelaySeconds == sec,
                                onClick = { viewModel.setAutoLockDelay(sec) },
                                label = { Text(label) }
                            )
                        }
                    }

                    Text("Recycle Bin Auto-Purge", style = MaterialTheme.typography.titleSmall, fontWeight = FontWeight.Bold)
                    Row(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                        listOf(7 to "7d", 30 to "30d", 90 to "90d").forEach { (days, label) ->
                            FilterChip(
                                selected = state.settings.trashRetentionDays == days,
                                onClick = { viewModel.setTrashRetentionDays(days) },
                                label = { Text(label) }
                            )
                        }
                    }

                    Row(
                        verticalAlignment = Alignment.CenterVertically,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Column(modifier = Modifier.weight(1f)) {
                            Text("Wipe Vault After 10 Failures", fontWeight = FontWeight.SemiBold)
                            Text("Off by default. Permanently shreds all data.", style = MaterialTheme.typography.bodySmall)
                        }
                        Switch(
                            checked = state.settings.autoWipeThreshold > 0,
                            onCheckedChange = { enable ->
                                if (enable) showAutoWipeConfirmDialog = true
                                else viewModel.setAutoWipeThreshold(0)
                            }
                        )
                    }
                }
            }
        }
    }

    if (showChangePasswordDialog) {
        AlertDialog(
            onDismissRequest = { showChangePasswordDialog = false },
            title = { Text("Change Master Password") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    HardenedPasswordField(label = "Current Password", onCharsChanged = viewModel::onCurrentPwdChanged)
                    HardenedPasswordField(label = "New Password", onCharsChanged = viewModel::onNewPwdChanged)
                    HardenedPasswordField(label = "Confirm New Password", onCharsChanged = viewModel::onConfirmPwdChanged)
                }
            },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.changePassword { showChangePasswordDialog = false }
                }) { Text("Update") }
            },
            dismissButton = {
                TextButton(onClick = { showChangePasswordDialog = false }) { Text("Cancel") }
            }
        )
    }

    state.newGroupedRecoveryChars?.let { chars ->
        AlertDialog(
            onDismissRequest = viewModel::clearDisplayedRecoveryKey,
            title = { Text("New Recovery Key (Shown Once)") },
            text = {
                Text(
                    text = chars.concatToString(),
                    fontFamily = FontFamily.Monospace,
                    fontWeight = FontWeight.Bold
                )
            },
            confirmButton = {
                TextButton(onClick = viewModel::clearDisplayedRecoveryKey) { Text("I Saved It") }
            }
        )
    }

    if (showAutoWipeConfirmDialog) {
        AlertDialog(
            onDismissRequest = { showAutoWipeConfirmDialog = false },
            title = { Text("Enable Destructive Auto-Wipe?") },
            text = {
                Text(
                    text = "Warning: Enabling this will crypto-shred and permanently delete ALL files in your vault after 10 consecutive wrong password attempts.",
                    color = MaterialTheme.colorScheme.error
                )
            },
            confirmButton = {
                TextButton(onClick = {
                    viewModel.setAutoWipeThreshold(10)
                    showAutoWipeConfirmDialog = false
                }) { Text("Enable Auto-Wipe") }
            },
            dismissButton = {
                TextButton(onClick = { showAutoWipeConfirmDialog = false }) { Text("Cancel") }
            }
        )
    }
}
