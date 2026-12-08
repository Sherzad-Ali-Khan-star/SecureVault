package com.securevault.feature.viewer

import android.net.Uri
import androidx.annotation.OptIn
import androidx.media3.common.C
import androidx.media3.common.util.UnstableApi
import androidx.media3.datasource.BaseDataSource
import androidx.media3.datasource.DataSpec
import com.securevault.domain.model.VaultItem
import com.securevault.domain.repository.VaultMediaAndBackupRepository
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.channels.SeekableByteChannel

/**
 * Custom Media3 [BaseDataSource] that decrypts Tink `StreamingAead` video blobs on the fly
 * through a [SeekableByteChannel] without ever writing plaintext to disk.
 */
@OptIn(UnstableApi::class)
class EncryptedVaultDataSource(
    private val item: VaultItem,
    private val mediaRepository: VaultMediaAndBackupRepository
) : BaseDataSource(/* isNetwork = */ false) {

    private var channel: SeekableByteChannel? = null
    private var currentUri: Uri? = null
    private var bytesRemaining: Long = 0L
    private var opened = false

    override fun open(dataSpec: DataSpec): Long {
        transferInitializing(dataSpec)
        currentUri = dataSpec.uri
        return try {
            val ch = mediaRepository.openSeekableDecryptedChannel(item)
            channel = ch
            val totalSize = ch.size()
            if (dataSpec.position > totalSize) {
                throw IOException("Requested seek position exceeds decrypted stream size.")
            }
            ch.position(dataSpec.position)
            bytesRemaining = if (dataSpec.length != C.LENGTH_UNSET.toLong()) {
                minOf(dataSpec.length, totalSize - dataSpec.position)
            } else {
                totalSize - dataSpec.position
            }
            opened = true
            transferStarted(dataSpec)
            bytesRemaining
        } catch (t: Throwable) {
            close()
            throw IOException("Failed to open encrypted media stream.", t)
        }
    }

    override fun read(buffer: ByteArray, offset: Int, length: Int): Int {
        if (length == 0) return 0
        if (bytesRemaining == 0L) return C.RESULT_END_OF_INPUT

        val activeChannel = channel ?: throw IOException("Stream is closed.")
        val toRead = minOf(length.toLong(), bytesRemaining).toInt()
        val byteBuffer = ByteBuffer.wrap(buffer, offset, toRead)
        val read = activeChannel.read(byteBuffer)
        if (read <= 0) return C.RESULT_END_OF_INPUT

        bytesRemaining -= read
        bytesTransferred(read)
        return read
    }

    override fun getUri(): Uri? = currentUri

    override fun close() {
        currentUri = null
        try {
            channel?.close()
        } finally {
            channel = null
            if (opened) {
                opened = false
                transferEnded()
            }
        }
    }
}
