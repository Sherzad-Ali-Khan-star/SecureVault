package com.securevault.app.security

import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import androidx.lifecycle.DefaultLifecycleObserver
import androidx.lifecycle.LifecycleOwner
import com.securevault.domain.repository.SecuritySettingsRepository
import com.securevault.domain.session.VaultSessionManager
import com.securevault.domain.session.VaultSessionState
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Enforces automatic locking on:
 * - App backgrounding (configurable delay, immediate 0s by default)
 * - Screen off (`ACTION_SCREEN_OFF`) and device lock
 * - User idle timeout while foregrounded
 *
 * Also exposes [isAppInBackground] so Activities immediately display a privacy shield in Recents.
 */
@Singleton
class AutoLockCoordinator @Inject constructor(
    @ApplicationContext private val context: Context,
    private val sessionManager: VaultSessionManager,
    private val settingsRepository: SecuritySettingsRepository
) : DefaultLifecycleObserver {

    private val scope = CoroutineScope(SupervisorJob() + Dispatchers.Main.immediate)
    private var backgroundLockJob: Job? = null
    private var idleLockJob: Job? = null

    private val _isAppInBackground = MutableStateFlow(false)
    val isAppInBackground: StateFlow<Boolean> = _isAppInBackground.asStateFlow()

    private val screenReceiver = object : BroadcastReceiver() {
        override fun onReceive(context: Context?, intent: Intent?) {
            when (intent?.action) {
                Intent.ACTION_SCREEN_OFF -> lockImmediately()
            }
        }
    }

    fun registerScreenStateReceiver() {
        val filter = IntentFilter(Intent.ACTION_SCREEN_OFF)
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            context.registerReceiver(screenReceiver, filter, Context.RECEIVER_NOT_EXPORTED)
        } else {
            @Suppress("UnspecifiedRegisterReceiverFlag")
            context.registerReceiver(screenReceiver, filter)
        }
    }

    override fun onStart(owner: LifecycleOwner) {
        _isAppInBackground.value = false
        backgroundLockJob?.cancel()
        backgroundLockJob = null
        resetIdleTimer()
    }

    override fun onStop(owner: LifecycleOwner) {
        _isAppInBackground.value = true
        idleLockJob?.cancel()
        scheduleBackgroundLock()
    }

    fun onUserInteraction() {
        if (!_isAppInBackground.value && sessionManager.sessionState.value is VaultSessionState.Unlocked) {
            resetIdleTimer()
        }
    }

    fun lockImmediately() {
        backgroundLockJob?.cancel()
        idleLockJob?.cancel()
        sessionManager.lockVault()
    }

    private fun scheduleBackgroundLock() {
        backgroundLockJob?.cancel()
        backgroundLockJob = scope.launch {
            val delaySec = settingsRepository.getSettings().autoLockDelaySeconds
            if (delaySec <= 0) {
                sessionManager.lockVault()
            } else {
                delay(delaySec * 1_000L)
                if (_isAppInBackground.value) {
                    sessionManager.lockVault()
                }
            }
        }
    }

    private fun resetIdleTimer() {
        idleLockJob?.cancel()
        idleLockJob = scope.launch {
            val idleSec = settingsRepository.getSettings().idleTimeoutSeconds
            delay(idleSec.coerceAtLeast(30) * 1_000L)
            if (sessionManager.sessionState.value is VaultSessionState.Unlocked) {
                sessionManager.lockVault()
            }
        }
    }
}
