package com.securevault.feature.vault

import android.net.Uri
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.securevault.core.crypto.SecretChars
import com.securevault.core.crypto.SecureMemory
import com.securevault.domain.model.VaultFolder
import com.securevault.domain.model.VaultItem
import com.securevault.domain.model.VaultStats
import com.securevault.domain.repository.ExportedFileGrant
import com.securevault.domain.repository.SecuritySettingsRepository
import com.securevault.domain.repository.VaultFileRepository
import com.securevault.domain.repository.VaultMediaAndBackupRepository
import com.securevault.domain.session.VaultSessionManager
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.ExperimentalCoroutinesApi
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.flatMapLatest
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import javax.inject.Inject

enum class VaultTab {
    FILES,
    TRASH
}

data class VaultDashboardUiState(
    val activeTab: VaultTab = VaultTab.FILES,
    val currentFolderId: String? = null,
    val folderStack: List<VaultFolder> = emptyList(),
    val folders: List<VaultFolder> = emptyList(),
    val items: List<VaultItem> = emptyList(),
    val trashedItems: List<VaultItem> = emptyList(),
    val stats: VaultStats = VaultStats(0, 0, 0, 0L),
    val searchQuery: String = "",
    val searchResults: List<VaultItem> = emptyList(),
    val pendingDeleteSourceUris: List<Uri> = emptyList(),
    val pendingExportGrant: ExportedFileGrant? = null,
    val isBusy: Boolean = false,
    val statusMessage: String? = null,
    val errorMessage: String? = null
)

@OptIn(ExperimentalCoroutinesApi::class)
@HiltViewModel
class VaultDashboardViewModel @Inject constructor(
    private val fileRepository: VaultFileRepository,
    private val mediaRepository: VaultMediaAndBackupRepository,
    private val settingsRepository: SecuritySettingsRepository,
    private val sessionManager: VaultSessionManager
) : ViewModel() {

    private val currentFolderIdFlow = MutableStateFlow<String?>(null)
    private val _uiState = MutableStateFlow(VaultDashboardUiState())
    val uiState: StateFlow<VaultDashboardUiState> = _uiState.asStateFlow()

    init {
        observeVaultContent()
        purgeExpiredTrashOnEntry()
    }

    private fun observeVaultContent() {
        viewModelScope.launch {
            combine(
                currentFolderIdFlow.flatMapLatest { fileRepository.observeFolders(it) },
                currentFolderIdFlow.flatMapLatest { fileRepository.observeActiveItems(it) },
                fileRepository.observeTrashedItems(),
                fileRepository.observeStats()
            ) { folders, items, trashed, stats ->
                // Refresh strictly in-memory search index whenever items change
                val allActive = fileRepository.getAllActiveItemsForSearch()
                sessionManager.updateSearchIndex(allActive)
                Quadruple(folders, items, trashed, stats)
            }.collect { (folders, items, trashed, stats) ->
                _uiState.update { state ->
                    val updatedSearch = if (state.searchQuery.isNotBlank()) {
                        sessionManager.searchInMemory(state.searchQuery)
                    } else {
                        emptyList()
                    }
                    state.copy(
                        folders = folders,
                        items = items,
                        trashedItems = trashed,
                        stats = stats,
                        searchResults = updatedSearch
                    )
                }
            }
        }
    }

    private fun purgeExpiredTrashOnEntry() {
        viewModelScope.launch {
            runCatching {
                val retention = settingsRepository.getSettings().trashRetentionDays
                fileRepository.purgeExpiredTrash(retention)
            }
        }
    }

    fun selectTab(tab: VaultTab) {
        _uiState.update { it.copy(activeTab = tab, errorMessage = null, statusMessage = null) }
    }

    fun openFolder(folder: VaultFolder) {
        currentFolderIdFlow.value = folder.id
        _uiState.update {
            it.copy(
                currentFolderId = folder.id,
                folderStack = it.folderStack + folder,
                searchQuery = "",
                searchResults = emptyList()
            )
        }
    }

    fun navigateUpFolder() {
        val currentStack = _uiState.value.folderStack
        if (currentStack.isEmpty()) return
        val newStack = currentStack.dropLast(1)
        val parentId = newStack.lastOrNull()?.id
        currentFolderIdFlow.value = parentId
        _uiState.update {
            it.copy(currentFolderId = parentId, folderStack = newStack)
        }
    }

    fun onSearchQueryChanged(query: String) {
        val results = if (query.isBlank()) emptyList() else sessionManager.searchInMemory(query)
        _uiState.update { it.copy(searchQuery = query, searchResults = results) }
    }

    fun importUris(uris: List<Uri>, deleteOriginalRequested: Boolean) {
        if (uris.isEmpty()) return
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null, statusMessage = null) }
            val folderId = _uiState.value.currentFolderId
            if (uris.size > 4) {
                mediaRepository.enqueueBackgroundImport(uris, folderId)
                _uiState.update {
                    it.copy(
                        isBusy = false,
                        statusMessage = "Encrypting ${uris.size} files in background."
                    )
                }
                return@launch
            }

            val deletableUris = mutableListOf<Uri>()
            var importedCount = 0
            var failureMessage: String? = null
            for (uri in uris) {
                val res = runCatching { mediaRepository.importFromUri(uri, folderId) }
                res.onSuccess { outcome ->
                    importedCount++
                    if (deleteOriginalRequested && outcome.supportsDeleteRequest) {
                        deletableUris += outcome.sourceUri
                    }
                }.onFailure { err ->
                    failureMessage = err.message ?: "Import failed."
                }
            }

            _uiState.update {
                it.copy(
                    isBusy = false,
                    pendingDeleteSourceUris = deletableUris,
                    statusMessage = if (importedCount > 0) "Encrypted $importedCount file(s)." else null,
                    errorMessage = failureMessage
                )
            }
        }
    }

    fun clearPendingDeleteUris() {
        _uiState.update { it.copy(pendingDeleteSourceUris = emptyList()) }
    }

    fun importScannedPdf(
        pdfBytes: ByteArray,
        firstPageThumbnailJpeg: ByteArray?,
        displayName: String,
        onDone: () -> Unit
    ) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            val result = runCatching {
                mediaRepository.importScannedPdfBytes(
                    pdfBytes = pdfBytes,
                    firstPageThumbnailJpeg = firstPageThumbnailJpeg,
                    displayName = displayName,
                    targetFolderId = _uiState.value.currentFolderId
                )
            }
            result.fold(
                onSuccess = {
                    _uiState.update { it.copy(isBusy = false, statusMessage = "Encrypted PDF saved.") }
                    onDone()
                },
                onFailure = { err ->
                    _uiState.update {
                        it.copy(isBusy = false, errorMessage = err.message ?: "Failed to save scanned PDF.")
                    }
                }
            )
        }
    }

    fun createFolder(name: String) {
        viewModelScope.launch {
            runCatching {
                fileRepository.createFolder(_uiState.value.currentFolderId, name)
            }.onFailure { err ->
                _uiState.update { it.copy(errorMessage = err.message ?: "Could not create folder.") }
            }
        }
    }

    fun deleteFolder(folderId: String) {
        viewModelScope.launch {
            fileRepository.deleteFolder(folderId)
        }
    }

    fun renameItem(itemId: String, newName: String) {
        viewModelScope.launch {
            runCatching { fileRepository.renameItem(itemId, newName) }
                .onFailure { err -> _uiState.update { it.copy(errorMessage = err.message) } }
        }
    }

    fun moveItem(itemId: String, targetFolderId: String?) {
        viewModelScope.launch {
            fileRepository.moveItem(itemId, targetFolderId)
        }
    }

    fun copyItem(itemId: String, targetFolderId: String?) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            runCatching { mediaRepository.copyItem(itemId, targetFolderId) }
                .onSuccess {
                    _uiState.update { it.copy(isBusy = false, statusMessage = "Encrypted copy created.") }
                }
                .onFailure { err ->
                    _uiState.update { it.copy(isBusy = false, errorMessage = err.message ?: "Copy failed.") }
                }
        }
    }

    fun moveToTrash(itemId: String) {
        viewModelScope.launch {
            fileRepository.moveToTrash(itemId)
            _uiState.update { it.copy(statusMessage = "Moved to Recycle Bin.") }
        }
    }

    fun restoreFromTrash(itemId: String) {
        viewModelScope.launch {
            fileRepository.restoreFromTrash(itemId)
            _uiState.update { it.copy(statusMessage = "Restored from Recycle Bin.") }
        }
    }

    fun permanentlyDelete(itemId: String) {
        viewModelScope.launch {
            fileRepository.permanentlyDeleteItem(itemId)
            _uiState.update { it.copy(statusMessage = "Crypto-shredded and overwritten.") }
        }
    }

    fun prepareExport(
        item: VaultItem,
        encryptedExport: Boolean,
        passphraseChars: CharArray?
    ) {
        viewModelScope.launch {
            _uiState.update { it.copy(isBusy = true, errorMessage = null) }
            val secretPass = passphraseChars?.let { SecretChars.copyFrom(it, wipeSource = true) }
            val res = withContext(Dispatchers.IO) {
                try {
                    runCatching {
                        mediaRepository.prepareExport(item, encryptedExport, secretPass)
                    }
                } finally {
                    secretPass?.close()
                }
            }
            res.fold(
                onSuccess = { grant ->
                    _uiState.update { it.copy(isBusy = false, pendingExportGrant = grant) }
                },
                onFailure = { err ->
                    _uiState.update {
                        it.copy(isBusy = false, errorMessage = err.message ?: "Export failed.")
                    }
                }
            )
        }
    }

    fun finishAndCleanupExport() {
        val grant = _uiState.value.pendingExportGrant ?: return
        _uiState.update { it.copy(pendingExportGrant = null) }
        grant.cleanup()
    }

    suspend fun loadThumbnailBytes(item: VaultItem): ByteArray? =
        runCatching { mediaRepository.loadDecryptedThumbnail(item) }.getOrNull()

    fun dismissMessages() {
        _uiState.update { it.copy(statusMessage = null, errorMessage = null) }
    }

    fun lockNow() {
        sessionManager.lockVault()
    }

    private data class Quadruple<A, B, C, D>(val a: A, val b: B, val c: C, val d: D)
}
