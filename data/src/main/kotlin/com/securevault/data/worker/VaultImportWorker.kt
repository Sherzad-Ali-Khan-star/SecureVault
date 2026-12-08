package com.securevault.data.worker

import android.app.NotificationChannel
import android.app.NotificationManager
import android.content.Context
import android.content.pm.ServiceInfo
import android.net.Uri
import android.os.Build
import androidx.core.app.NotificationCompat
import androidx.hilt.work.HiltWorker
import androidx.work.CoroutineWorker
import androidx.work.Data
import androidx.work.ForegroundInfo
import androidx.work.WorkerParameters
import com.securevault.domain.repository.VaultMediaAndBackupRepository
import com.securevault.domain.session.VaultSessionManager
import com.securevault.domain.session.VaultSessionState
import dagger.assisted.Assisted
import dagger.assisted.AssistedInject

/**
 * Resumable background WorkManager job for importing batches of large files while unlocked.
 * Notifications use [NotificationCompat.VISIBILITY_SECRET] with zero file names or vault details.
 */
@HiltWorker
class VaultImportWorker @AssistedInject constructor(
    @Assisted appContext: Context,
    @Assisted workerParams: WorkerParameters,
    private val mediaRepository: VaultMediaAndBackupRepository,
    private val sessionManager: VaultSessionManager
) : CoroutineWorker(appContext, workerParams) {

    override suspend fun doWork(): Result {
        val uriStrings = inputData.getStringArray(KEY_URIS).orEmpty()
        if (uriStrings.isEmpty()) return Result.success()
        val folderId = inputData.getString(KEY_FOLDER_ID)
        val startIndex = inputData.getInt(KEY_RESUME_INDEX, 0)

        setForeground(createForegroundInfo(startIndex, uriStrings.size))

        for (index in startIndex until uriStrings.size) {
            if (sessionManager.sessionState.value !is VaultSessionState.Unlocked) {
                return Result.failure(
                    Data.Builder()
                        .putInt(KEY_RESUME_INDEX, index)
                        .putString(KEY_ERROR, "Vault locked during import.")
                        .build()
                )
            }
            val uri = Uri.parse(uriStrings[index])
            val outcome = runCatching {
                mediaRepository.importFromUri(uri, folderId)
            }
            if (outcome.isFailure) {
                return Result.retry()
            }
            setProgress(
                Data.Builder()
                    .putInt(KEY_COMPLETED_COUNT, index + 1)
                    .putInt(KEY_TOTAL_COUNT, uriStrings.size)
                    .build()
            )
            setForeground(createForegroundInfo(index + 1, uriStrings.size))
        }
        return Result.success()
    }

    private fun createForegroundInfo(completed: Int, total: Int): ForegroundInfo {
        val manager = applicationContext.getSystemService(Context.NOTIFICATION_SERVICE) as NotificationManager
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
            val channel = NotificationChannel(
                CHANNEL_ID,
                "Encrypted Vault Operations",
                NotificationManager.IMPORTANCE_LOW
            ).apply {
                lockscreenVisibility = NotificationCompat.VISIBILITY_SECRET
            }
            manager.createNotificationChannel(channel)
        }

        val notification = NotificationCompat.Builder(applicationContext, CHANNEL_ID)
            .setContentTitle("Encrypting files")
            .setContentText("Processing item $completed of $total")
            .setSmallIcon(android.R.drawable.ic_lock_lock)
            .setVisibility(NotificationCompat.VISIBILITY_SECRET)
            .setOngoing(true)
            .setProgress(total, completed, false)
            .build()

        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) {
            ForegroundInfo(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_DATA_SYNC
            )
        } else {
            ForegroundInfo(NOTIFICATION_ID, notification)
        }
    }

    companion object {
        const val KEY_URIS = "key_uris"
        const val KEY_FOLDER_ID = "key_folder_id"
        const val KEY_RESUME_INDEX = "key_resume_index"
        const val KEY_COMPLETED_COUNT = "key_completed"
        const val KEY_TOTAL_COUNT = "key_total"
        const val KEY_ERROR = "key_error"
        private const val CHANNEL_ID = "securevault_worker"
        private const val NOTIFICATION_ID = 4091
    }
}
