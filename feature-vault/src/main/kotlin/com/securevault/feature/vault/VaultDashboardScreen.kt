package com.securevault.feature.vault

import android.app.Activity
import android.content.Intent
import android.graphics.BitmapFactory
import android.os.Build
import android.provider.MediaStore
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.IntentSenderRequest
import androidx.activity.result.PickVisualMediaRequest
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.Image
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.lazy.LazyColumn
import androidx.compose.foundation.lazy.LazyRow
import androidx.compose.foundation.lazy.items
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Backup
import androidx.compose.material.icons.filled.CameraAlt
import androidx.compose.material.icons.filled.CreateNewFolder
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material.icons.filled.DeleteForever
import androidx.compose.material.icons.filled.Description
import androidx.compose.material.icons.filled.Folder
import androidx.compose.material.icons.filled.Image
import androidx.compose.material.icons.filled.Lock
import androidx.compose.material.icons.filled.MoreVert
import androidx.compose.material.icons.filled.PhotoLibrary
import androidx.compose.material.icons.filled.PictureAsPdf
import androidx.compose.material.icons.filled.RestoreFromTrash
import androidx.compose.material.icons.filled.Search
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material.icons.filled.VideoFile
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.AssistChip
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Checkbox
import androidx.compose.material3.DropdownMenu
import androidx.compose.material3.DropdownMenuItem
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.LinearProgressIndicator
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.NavigationBar
import androidx.compose.material3.NavigationBarItem
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.produceState
import androidx.compose.runtime.remember
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.ImageBitmap
import androidx.compose.ui.graphics.asImageBitmap
import androidx.compose.ui.layout.ContentScale
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextOverflow
import androidx.compose.ui.unit.dp
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import com.securevault.domain.model.VaultFolder
import com.securevault.domain.model.VaultItem
import com.securevault.domain.model.VaultItemType
import java.text.DecimalFormat

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun VaultDashboardScreen(
    onOpenItem: (VaultItem) -> Unit,
    onOpenScanner: () -> Unit,
    onOpenBackup: () -> Unit,
    onOpenSettings: () -> Unit,
    viewModel: VaultDashboardViewModel = hiltViewModel()
) {
    val state by viewModel.uiState.collectAsStateWithLifecycle()
    val context = LocalContext.current

    var showNewFolderDialog by remember { mutableStateOf(false) }
    var deleteOriginalAfterImport by remember { mutableStateOf(false) }
    var showImportOptionsDialog by remember { mutableStateOf(false) }
    var pendingRenameItem by remember { mutableStateOf<VaultItem?>(null) }
    var pendingMoveItem by remember { mutableStateOf<VaultItem?>(null) }
    var pendingExportItem by remember { mutableStateOf<VaultItem?>(null) }

    val safDocumentLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.OpenMultipleDocuments()
    ) { uris ->
        if (uris.isNotEmpty()) {
            viewModel.importUris(uris, deleteOriginalAfterImport)
        }
    }

    val photoPickerLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.PickMultipleVisualMedia()
    ) { uris ->
        if (uris.isNotEmpty()) {
            viewModel.importUris(uris, deleteOriginalAfterImport)
        }
    }

    val deleteRequestLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartIntentSenderForResult()
    ) {
        viewModel.clearPendingDeleteUris()
    }

    val shareLauncher = rememberLauncherForActivityResult(
        ActivityResultContracts.StartActivityForResult()
    ) {
        viewModel.finishAndCleanupExport()
    }

    // Trigger MediaStore.createDeleteRequest on API 30+ after successful import
    LaunchedEffect(state.pendingDeleteSourceUris) {
        val uris = state.pendingDeleteSourceUris
        if (uris.isNotEmpty()) {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                val pi = MediaStore.createDeleteRequest(context.contentResolver, uris)
                deleteRequestLauncher.launch(IntentSenderRequest.Builder(pi.intentSender).build())
            } else {
                uris.forEach { uri ->
                    runCatching { context.contentResolver.delete(uri, null, null) }
                }
                viewModel.clearPendingDeleteUris()
            }
        }
    }

    // Launch scoped FileProvider share intent when export preparation completes
    LaunchedEffect(state.pendingExportGrant) {
        val grant = state.pendingExportGrant ?: return@LaunchedEffect
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = grant.mimeType
            putExtra(Intent.EXTRA_STREAM, grant.shareUri)
            addFlags(Intent.FLAG_GRANT_READ_URI_PERMISSION)
        }
        shareLauncher.launch(Intent.createChooser(sendIntent, "Export ${grant.displayName}"))
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    val title = state.folderStack.lastOrNull()?.name ?: "SecureVault"
                    Text(title, maxLines = 1, overflow = TextOverflow.Ellipsis)
                },
                navigationIcon = {
                    if (state.folderStack.isNotEmpty() && state.activeTab == VaultTab.FILES) {
                        IconButton(onClick = viewModel::navigateUpFolder) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, contentDescription = "Back folder")
                        }
                    }
                },
                actions = {
                    IconButton(onClick = onOpenBackup) {
                        Icon(Icons.Default.Backup, contentDescription = "Backup and Restore")
                    }
                    IconButton(onClick = onOpenSettings) {
                        Icon(Icons.Default.Settings, contentDescription = "Security Settings")
                    }
                    IconButton(onClick = viewModel::lockNow) {
                        Icon(Icons.Default.Lock, contentDescription = "Lock Vault Immediately")
                    }
                }
            )
        },
        bottomBar = {
            NavigationBar {
                NavigationBarItem(
                    selected = state.activeTab == VaultTab.FILES,
                    onClick = { viewModel.selectTab(VaultTab.FILES) },
                    icon = { Icon(Icons.Default.Folder, contentDescription = null) },
                    label = { Text("Vault") }
                )
                NavigationBarItem(
                    selected = state.activeTab == VaultTab.TRASH,
                    onClick = { viewModel.selectTab(VaultTab.TRASH) },
                    icon = { Icon(Icons.Default.Delete, contentDescription = null) },
                    label = { Text("Recycle Bin (${state.stats.trashedFiles})") }
                )
            }
        }
    ) { padding ->
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(padding)
                .padding(horizontal = 16.dp),
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            if (state.isBusy) {
                LinearProgressIndicator(modifier = Modifier.fillMaxWidth())
            }

            state.errorMessage?.let { msg ->
                Text(msg, color = MaterialTheme.colorScheme.error, style = MaterialTheme.typography.bodySmall)
            }
            state.statusMessage?.let { msg ->
                Text(msg, color = MaterialTheme.colorScheme.primary, style = MaterialTheme.typography.bodySmall)
            }

            if (state.activeTab == VaultTab.FILES) {
                StatsBanner(
                    totalFiles = state.stats.totalFiles,
                    totalFolders = state.stats.totalFolders,
                    totalBytes = state.stats.totalEncryptedBytes
                )

                // Quick actions
                LazyRow(horizontalArrangement = Arrangement.spacedBy(8.dp)) {
                    item {
                        AssistChip(
                            onClick = { showImportOptionsDialog = true },
                            label = { Text("Import Files") },
                            leadingIcon = { Icon(Icons.Default.Add, contentDescription = null) }
                        )
                    }
                    item {
                        AssistChip(
                            onClick = {
                                photoPickerLauncher.launch(
                                    PickVisualMediaRequest(ActivityResultContracts.PickVisualMedia.ImageAndVideo)
                                )
                            },
                            label = { Text("Photo Picker") },
                            leadingIcon = { Icon(Icons.Default.PhotoLibrary, contentDescription = null) }
                        )
                    }
                    item {
                        AssistChip(
                            onClick = onOpenScanner,
                            label = { Text("Scan PDF") },
                            leadingIcon = { Icon(Icons.Default.CameraAlt, contentDescription = null) }
                        )
                    }
                    item {
                        AssistChip(
                            onClick = { showNewFolderDialog = true },
                            label = { Text("New Folder") },
                            leadingIcon = { Icon(Icons.Default.CreateNewFolder, contentDescription = null) }
                        )
                    }
                }

                // In-memory metadata search
                OutlinedTextField(
                    value = state.searchQuery,
                    onValueChange = viewModel::onSearchQueryChanged,
                    placeholder = { Text("Search decrypted names in memory...") },
                    leadingIcon = { Icon(Icons.Default.Search, contentDescription = null) },
                    singleLine = true,
                    modifier = Modifier.fillMaxWidth()
                )

                val visibleItems = if (state.searchQuery.isNotBlank()) state.searchResults else state.items

                LazyColumn(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    if (state.searchQuery.isBlank()) {
                        items(state.folders, key = { "folder_${it.id}" }) { folder ->
                            FolderRow(
                                folder = folder,
                                onClick = { viewModel.openFolder(folder) },
                                onDelete = { viewModel.deleteFolder(folder.id) }
                            )
                        }
                    }

                    items(visibleItems, key = { "item_${it.id}" }) { item ->
                        VaultItemRow(
                            item = item,
                            loadThumb = { viewModel.loadThumbnailBytes(item) },
                            onClick = { onOpenItem(item) },
                            onRename = { pendingRenameItem = item },
                            onMove = { pendingMoveItem = item },
                            onCopy = { viewModel.copyItem(item.id, state.currentFolderId) },
                            onExport = { pendingExportItem = item },
                            onTrash = { viewModel.moveToTrash(item.id) }
                        )
                    }

                    item { Spacer(Modifier.height(16.dp)) }
                }
            } else {
                Text(
                    text = "Trashed items remain encrypted and auto-purge after retention period.",
                    style = MaterialTheme.typography.bodySmall,
                    color = MaterialTheme.colorScheme.onSurfaceVariant
                )
                LazyColumn(
                    modifier = Modifier.weight(1f),
                    verticalArrangement = Arrangement.spacedBy(8.dp)
                ) {
                    items(state.trashedItems, key = { "trash_${it.id}" }) { item ->
                        TrashItemRow(
                            item = item,
                            onRestore = { viewModel.restoreFromTrash(item.id) },
                            onPermanentDelete = { viewModel.permanentlyDelete(item.id) }
                        )
                    }
                }
            }
        }
    }

    if (showImportOptionsDialog) {
        AlertDialog(
            onDismissRequest = { showImportOptionsDialog = false },
            title = { Text("Import & Encrypt Files") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text("Files are stream-encrypted directly into the vault without creating unencrypted copies.")
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(
                            checked = deleteOriginalAfterImport,
                            onCheckedChange = { deleteOriginalAfterImport = it }
                        )
                        Text("Request deletion of original after import", style = MaterialTheme.typography.bodyMedium)
                    }
                    if (deleteOriginalAfterImport) {
                        Text(
                            text = "Note: Deletion on flash storage outside the vault is handled by the OS and is not guaranteed to be forensically unrecoverable.",
                            style = MaterialTheme.typography.bodySmall,
                            color = MaterialTheme.colorScheme.error
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        showImportOptionsDialog = false
                        safDocumentLauncher.launch(arrayOf("*/*"))
                    }
                ) { Text("Choose Files") }
            },
            dismissButton = {
                TextButton(onClick = { showImportOptionsDialog = false }) { Text("Cancel") }
            }
        )
    }

    if (showNewFolderDialog) {
        var folderName by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { showNewFolderDialog = false },
            title = { Text("Create Encrypted Folder") },
            text = {
                OutlinedTextField(
                    value = folderName,
                    onValueChange = { folderName = it },
                    label = { Text("Folder Name") },
                    singleLine = true
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        if (folderName.isNotBlank()) {
                            viewModel.createFolder(folderName)
                            showNewFolderDialog = false
                        }
                    }
                ) { Text("Create") }
            },
            dismissButton = {
                TextButton(onClick = { showNewFolderDialog = false }) { Text("Cancel") }
            }
        )
    }

    pendingRenameItem?.let { item ->
        var newName by remember(item.id) { mutableStateOf(item.displayName) }
        AlertDialog(
            onDismissRequest = { pendingRenameItem = null },
            title = { Text("Rename File") },
            text = {
                OutlinedTextField(
                    value = newName,
                    onValueChange = { newName = it },
                    singleLine = true
                )
            },
            confirmButton = {
                TextButton(
                    onClick = {
                        if (newName.isNotBlank()) {
                            viewModel.renameItem(item.id, newName)
                            pendingRenameItem = null
                        }
                    }
                ) { Text("Save") }
            },
            dismissButton = {
                TextButton(onClick = { pendingRenameItem = null }) { Text("Cancel") }
            }
        )
    }

    pendingMoveItem?.let { item ->
        AlertDialog(
            onDismissRequest = { pendingMoveItem = null },
            title = { Text("Move \"${item.displayName}\"") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(6.dp)) {
                    TextButton(onClick = {
                        viewModel.moveItem(item.id, null)
                        pendingMoveItem = null
                    }) { Text("Vault Root") }
                    state.folders.forEach { folder ->
                        TextButton(onClick = {
                            viewModel.moveItem(item.id, folder.id)
                            pendingMoveItem = null
                        }) { Text(folder.name) }
                    }
                }
            },
            confirmButton = {},
            dismissButton = {
                TextButton(onClick = { pendingMoveItem = null }) { Text("Cancel") }
            }
        )
    }

    pendingExportItem?.let { item ->
        var encryptedExport by remember { mutableStateOf(false) }
        var exportPass by remember { mutableStateOf("") }
        AlertDialog(
            onDismissRequest = { pendingExportItem = null },
            title = { Text("Export / Share File") },
            text = {
                Column(verticalArrangement = Arrangement.spacedBy(8.dp)) {
                    Text(
                        text = if (encryptedExport) {
                            "Encrypted export wraps the file in an authenticated .svenc container protected by a passphrase."
                        } else {
                            "Warning: Exporting unencrypted exposes this file outside SecureVault's encryption. The temporary share copy is deleted afterward."
                        },
                        color = if (encryptedExport) MaterialTheme.colorScheme.onSurface else MaterialTheme.colorScheme.error,
                        style = MaterialTheme.typography.bodySmall
                    )
                    Row(verticalAlignment = Alignment.CenterVertically) {
                        Checkbox(checked = encryptedExport, onCheckedChange = { encryptedExport = it })
                        Text("Export Encrypted (.svenc)")
                    }
                    if (encryptedExport) {
                        OutlinedTextField(
                            value = exportPass,
                            onValueChange = { exportPass = it },
                            label = { Text("Export Passphrase") },
                            singleLine = true
                        )
                    }
                }
            },
            confirmButton = {
                TextButton(
                    enabled = !encryptedExport || exportPass.length >= 8,
                    onClick = {
                        val passChars = if (encryptedExport) exportPass.toCharArray() else null
                        exportPass = ""
                        viewModel.prepareExport(item, encryptedExport, passChars)
                        pendingExportItem = null
                    }
                ) { Text("Export") }
            },
            dismissButton = {
                TextButton(onClick = { pendingExportItem = null }) { Text("Cancel") }
            }
        )
    }
}

@Composable
private fun StatsBanner(totalFiles: Int, totalFolders: Int, totalBytes: Long) {
    Card(
        colors = CardDefaults.cardColors(containerColor = MaterialTheme.colorScheme.primaryContainer),
        modifier = Modifier.fillMaxWidth()
    ) {
        Row(
            modifier = Modifier
                .fillMaxWidth()
                .padding(14.dp),
            horizontalArrangement = Arrangement.SpaceBetween
        ) {
            Column {
                Text("Files", style = MaterialTheme.typography.labelMedium)
                Text("$totalFiles", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            }
            Column {
                Text("Folders", style = MaterialTheme.typography.labelMedium)
                Text("$totalFolders", style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            }
            Column {
                Text("Encrypted Size", style = MaterialTheme.typography.labelMedium)
                Text(formatSize(totalBytes), style = MaterialTheme.typography.titleLarge, fontWeight = FontWeight.Bold)
            }
        }
    }
}

@Composable
private fun FolderRow(
    folder: VaultFolder,
    onClick: () -> Unit,
    onDelete: () -> Unit
) {
    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(Icons.Default.Folder, contentDescription = null, tint = MaterialTheme.colorScheme.primary)
            Column(modifier = Modifier.weight(1f)) {
                Text(folder.name, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("${folder.itemCount} items", style = MaterialTheme.typography.bodySmall)
            }
            IconButton(onClick = onDelete) {
                Icon(Icons.Default.Delete, contentDescription = "Delete Folder")
            }
        }
    }
}

@Composable
private fun VaultItemRow(
    item: VaultItem,
    loadThumb: suspend () -> ByteArray?,
    onClick: () -> Unit,
    onRename: () -> Unit,
    onMove: () -> Unit,
    onCopy: () -> Unit,
    onExport: () -> Unit,
    onTrash: () -> Unit
) {
    var menuExpanded by remember { mutableStateOf(false) }
    val thumbBitmap by produceState<ImageBitmap?>(initialValue = null, key1 = item.id) {
        val bytes = loadThumb()
        value = bytes?.let {
            BitmapFactory.decodeByteArray(it, 0, it.size)?.asImageBitmap()
        }
    }

    Card(
        modifier = Modifier
            .fillMaxWidth()
            .clickable(onClick = onClick)
    ) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Surface(
                shape = RoundedCornerShape(8.dp),
                color = MaterialTheme.colorScheme.surfaceVariant,
                modifier = Modifier.size(48.dp)
            ) {
                val bmp = thumbBitmap
                if (bmp != null) {
                    Image(
                        bitmap = bmp,
                        contentDescription = null,
                        contentScale = ContentScale.Crop,
                        modifier = Modifier
                            .fillMaxSize()
                            .clip(RoundedCornerShape(8.dp))
                    )
                } else {
                    Box(contentAlignment = Alignment.Center) {
                        Icon(
                            imageVector = when (item.itemType) {
                                VaultItemType.PHOTO -> Icons.Default.Image
                                VaultItemType.VIDEO -> Icons.Default.VideoFile
                                VaultItemType.PDF -> Icons.Default.PictureAsPdf
                                else -> Icons.Default.Description
                            },
                            contentDescription = null
                        )
                    }
                }
            }
            Column(modifier = Modifier.weight(1f)) {
                Text(item.displayName, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text("${formatSize(item.sizeBytes)} • ${item.itemType.name}", style = MaterialTheme.typography.bodySmall)
            }
            Box {
                IconButton(onClick = { menuExpanded = true }) {
                    Icon(Icons.Default.MoreVert, contentDescription = "File Actions")
                }
                DropdownMenu(expanded = menuExpanded, onDismissRequest = { menuExpanded = false }) {
                    DropdownMenuItem(text = { Text("Rename") }, onClick = { menuExpanded = false; onRename() })
                    DropdownMenuItem(text = { Text("Move") }, onClick = { menuExpanded = false; onMove() })
                    DropdownMenuItem(text = { Text("Copy") }, onClick = { menuExpanded = false; onCopy() })
                    DropdownMenuItem(text = { Text("Export / Share") }, onClick = { menuExpanded = false; onExport() })
                    DropdownMenuItem(text = { Text("Move to Bin") }, onClick = { menuExpanded = false; onTrash() })
                }
            }
        }
    }
}

@Composable
private fun TrashItemRow(
    item: VaultItem,
    onRestore: () -> Unit,
    onPermanentDelete: () -> Unit
) {
    Card(modifier = Modifier.fillMaxWidth()) {
        Row(
            modifier = Modifier.padding(12.dp),
            verticalAlignment = Alignment.CenterVertically,
            horizontalArrangement = Arrangement.spacedBy(8.dp)
        ) {
            Column(modifier = Modifier.weight(1f)) {
                Text(item.displayName, style = MaterialTheme.typography.titleMedium, maxLines = 1, overflow = TextOverflow.Ellipsis)
                Text(formatSize(item.sizeBytes), style = MaterialTheme.typography.bodySmall)
            }
            IconButton(onClick = onRestore) {
                Icon(Icons.Default.RestoreFromTrash, contentDescription = "Restore File")
            }
            IconButton(onClick = onPermanentDelete) {
                Icon(Icons.Default.DeleteForever, contentDescription = "Shred Permanently", tint = MaterialTheme.colorScheme.error)
            }
        }
    }
}

private fun formatSize(bytes: Long): String {
    if (bytes < 1024L) return "$bytes B"
    val kb = bytes / 1024.0
    if (kb < 1024.0) return "${DecimalFormat("#.#").format(kb)} KB"
    val mb = kb / 1024.0
    if (mb < 1024.0) return "${DecimalFormat("#.#").format(mb)} MB"
    val gb = mb / 1024.0
    return "${DecimalFormat("#.##").format(gb)} GB"
}
