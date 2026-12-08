package com.securevault.feature.viewer

import android.graphics.Bitmap
import android.graphics.BitmapFactory
import android.graphics.pdf.PdfRenderer
import android.os.ParcelFileDescriptor
import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.securevault.core.crypto.SecureMemory
import com.securevault.domain.model.VaultItem
import com.securevault.domain.model.VaultItemType
import com.securevault.domain.repository.VaultFileRepository
import com.securevault.domain.repository.VaultMediaAndBackupRepository
import dagger.hilt.android.lifecycle.HiltViewModel
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withContext
import java.io.File
import java.nio.charset.StandardCharsets
import javax.inject.Inject

sealed interface ViewerContent {
    data object Loading : ViewerContent
    data class ImageContent(val bitmap: Bitmap) : ViewerContent
    data class VideoContent(val item: VaultItem) : ViewerContent
    data class PdfContent(val pageBitmaps: List<Bitmap>) : ViewerContent
    data class TextContent(val text: String) : ViewerContent
    data class BinarySummaryContent(val item: VaultItem) : ViewerContent
    data class ErrorContent(val message: String) : ViewerContent
}

data class FileViewerUiState(
    val item: VaultItem? = null,
    val content: ViewerContent = ViewerContent.Loading
)

@HiltViewModel
class FileViewerViewModel @Inject constructor(
    private val fileRepository: VaultFileRepository,
    val mediaRepository: VaultMediaAndBackupRepository
) : ViewModel() {

    private val _uiState = MutableStateFlow(FileViewerUiState())
    val uiState: StateFlow<FileViewerUiState> = _uiState.asStateFlow()

    private var ephemeralPdfFile: File? = null

    fun loadItem(itemId: String) {
        viewModelScope.launch {
            _uiState.value = FileViewerUiState(content = ViewerContent.Loading)
            val item = fileRepository.getItemById(itemId)
            if (item == null) {
                _uiState.value = FileViewerUiState(content = ViewerContent.ErrorContent("File not found."))
                return@launch
            }
            _uiState.update { it.copy(item = item) }

            val content = withContext(Dispatchers.IO) {
                runCatching {
                    when (item.itemType) {
                        VaultItemType.PHOTO -> {
                            val bytes = mediaRepository.decryptToMemory(item, maxBytes = 32 * 1024 * 1024)
                            try {
                                val bmp = BitmapFactory.decodeByteArray(bytes, 0, bytes.size)
                                    ?: error("Unable to decode image.")
                                ViewerContent.ImageContent(bmp)
                            } finally {
                                SecureMemory.wipe(bytes)
                            }
                        }
                        VaultItemType.VIDEO -> ViewerContent.VideoContent(item)
                        VaultItemType.PDF -> renderPdfSafely(item)
                        VaultItemType.DOCUMENT -> {
                            val bytes = mediaRepository.decryptToMemory(item, maxBytes = 2 * 1024 * 1024)
                            try {
                                ViewerContent.TextContent(String(bytes, StandardCharsets.UTF_8))
                            } finally {
                                SecureMemory.wipe(bytes)
                            }
                        }
                        VaultItemType.ARCHIVE,
                        VaultItemType.OTHER -> ViewerContent.BinarySummaryContent(item)
                    }
                }.getOrElse { err ->
                    ViewerContent.ErrorContent(err.message ?: "Integrity check or decryption failed.")
                }
            }
            _uiState.update { it.copy(content = content) }
        }
    }

    private suspend fun renderPdfSafely(item: VaultItem): ViewerContent {
        // PdfRenderer strictly requires a seekable FileDescriptor; use no-backup app-private file
        // and immediately overwrite + delete after rendering pages into memory.
        val tempFile = mediaRepository.decryptToEphemeralViewFile(item)
        ephemeralPdfFile = tempFile
        return try {
            val pages = mutableListOf<Bitmap>()
            ParcelFileDescriptor.open(tempFile, ParcelFileDescriptor.MODE_READ_ONLY).use { pfd ->
                PdfRenderer(pfd).use { renderer ->
                    val maxPages = minOf(renderer.pageCount, 40)
                    for (i in 0 until maxPages) {
                        renderer.openPage(i).use { page ->
                            val targetW = 1080
                            val targetH = ((page.height.toFloat() / page.width.coerceAtLeast(1)) * targetW)
                                .toInt().coerceIn(200, 2400)
                            val bmp = Bitmap.createBitmap(targetW, targetH, Bitmap.Config.ARGB_8888)
                            bmp.eraseColor(android.graphics.Color.WHITE)
                            page.render(bmp, null, null, PdfRenderer.Page.RENDER_MODE_FOR_DISPLAY)
                            pages += bmp
                        }
                    }
                }
            }
            ViewerContent.PdfContent(pages)
        } finally {
            mediaRepository.secureDeleteTempFile(tempFile)
            ephemeralPdfFile = null
        }
    }

    fun releaseSensitiveContent() {
        ephemeralPdfFile?.let {
            mediaRepository.secureDeleteTempFile(it)
            ephemeralPdfFile = null
        }
        when (val c = _uiState.value.content) {
            is ViewerContent.ImageContent -> if (!c.bitmap.isRecycled) c.bitmap.recycle()
            is ViewerContent.PdfContent -> c.pageBitmaps.forEach { if (!it.isRecycled) it.recycle() }
            else -> Unit
        }
        _uiState.value = FileViewerUiState()
    }

    override fun onCleared() {
        super.onCleared()
        releaseSensitiveContent()
    }
}
