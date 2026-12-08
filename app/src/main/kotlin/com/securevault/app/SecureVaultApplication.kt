package com.securevault.app

import android.app.Application
import androidx.hilt.work.HiltWorkerFactory
import androidx.lifecycle.ProcessLifecycleOwner
import androidx.work.Configuration
import com.securevault.app.security.AutoLockCoordinator
import com.securevault.data.storage.VaultBlobStorage
import com.securevault.domain.session.VaultSessionManager
import dagger.hilt.android.HiltAndroidApp
import javax.inject.Inject

@HiltAndroidApp
class SecureVaultApplication : Application(), Configuration.Provider {

    @Inject
    lateinit var workerFactory: HiltWorkerFactory

    @Inject
    lateinit var autoLockCoordinator: AutoLockCoordinator

    @Inject
    lateinit var sessionManager: VaultSessionManager

    @Inject
    lateinit var blobStorage: VaultBlobStorage

    override val workManagerConfiguration: Configuration
        get() = Configuration.Builder()
            .setWorkerFactory(workerFactory)
            .build()

    override fun onCreate() {
        super.onCreate()
        // Ensure any transient decrypted caches are always wiped whenever the vault locks
        sessionManager.registerCleanupHook {
            blobStorage.wipeAllTransientFiles()
        }
        // Scrub stale transient files left from an unexpected process death
        blobStorage.wipeAllTransientFiles()

        ProcessLifecycleOwner.get().lifecycle.addObserver(autoLockCoordinator)
        autoLockCoordinator.registerScreenStateReceiver()
    }
}
