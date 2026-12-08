package com.securevault.feature.backup

import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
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
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.ui.Modifier
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.securevault.feature.auth.components.HardenedPasswordField

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun BackupRestoreScreen(
    onBack: () -> Unit,
    viewModel: BackupViewModel = hiltViewModel()
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()

    val createBackupLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.CreateDocument("application/octet-stream")
    ) { uri ->
        if (uri != null) viewModel.exportBackup(uri)
    }

    val openRestoreLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenDocument()
    ) { uri ->
        if (uri != null) viewModel.stageRestoreUri(uri)
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Offline Backup & Restore") },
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
            if (state.isBusy) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            state.errorMessage?.let {
                Text(it, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            state.statusMessage?.let {
                Text(it, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text("Export Authenticated Backup", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text(
                        text = "Creates a single versioned, Argon2id + HMAC-SHA256 authenticated archive saved to local storage you choose. Never uploaded anywhere.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    HardenedPasswordField(
                        label = "Backup Passphrase (min 10 chars)",
                        enabled = !state.isBusy,
                        onCharsChanged = viewModel::onBackupPassChanged
                    )
                    HardenedPasswordField(
                        label = "Confirm Backup Passphrase",
                        enabled = !state.isBusy,
                        onCharsChanged = viewModel::onConfirmBackupPassChanged
                    )
                    Button(
                        enabled = !state.isBusy,
                        onClick = { createBackupLauncher.launch("securevault_backup.svbk") },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Choose Destination & Create Backup")
                    }
                }
            }

            Card(modifier = Modifier.fillMaxWidth()) {
                Column(
                    modifier = Modifier.padding(16.dp),
                    verticalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    Text("Restore From Backup", style = MaterialTheme.typography.titleMedium, fontWeight = FontWeight.Bold)
                    Text(
                        text = "Integrity and version are verified before modifying any existing vault data. You will be asked to confirm before overwriting.",
                        style = MaterialTheme.typography.bodySmall
                    )
                    OutlinedButton(
                        enabled = !state.isBusy,
                        onClick = { openRestoreLauncher.launch(arrayOf("*/*")) },
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text("Select Backup Archive (.svbk)")
                    }
                }
            }
        }
    }

    if (state.confirmOverwriteVisible) {
        AlertDialog(
            onDismissRequest = viewModel::dismissRestoreConfirmation,
            title = { Text("Confirm Vault Restore") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(10.dp)) {
                    Text(
                        text = "If the backup archive passes cryptographic verification, it will replace your current vault and lock the session.",
                        color = MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                    HardenedPasswordField(
                        label = "Backup Passphrase",
                        enabled = !state.isBusy,
                        onCharsChanged = viewModel::onRestorePassChanged
                    )
                }
            },
            confirmButton = {
                TextButton(onClick = viewModel::confirmAndRestore) { Text("Verify & Restore") }
            },
            dismissButton = {
                TextButton(onClick = viewModel::dismissRestoreConfirmation) { Text("Cancel") }
            }
        )
    }
}
