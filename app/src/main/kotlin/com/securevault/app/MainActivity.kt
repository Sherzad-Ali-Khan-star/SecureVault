package com.securevault.app

import android.os.Build
import android.os.Bundle
import android.view.WindowManager
import androidx.activity.compose.setContent
import androidx.activity.enableEdgeToEdge
import androidx.compose.foundation.background
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Shield
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.Icon
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.LaunchedEffect
import androidx.compose.runtime.getValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.hilt.navigation.compose.hiltViewModel
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.navigation.NavType
import androidx.navigation.compose.NavHost
import androidx.navigation.compose.composable
import androidx.navigation.compose.rememberNavController
import androidx.navigation.navArgument
import com.securevault.app.security.AutoLockCoordinator
import com.securevault.app.theme.SecureVaultTheme
import com.securevault.domain.session.VaultSessionManager
import com.securevault.domain.session.VaultSessionState
import com.securevault.feature.auth.AuthScreenMode
import com.securevault.feature.auth.AuthViewModel
import com.securevault.feature.auth.OnboardingFlowScreen
import com.securevault.feature.auth.RecoveryResetScreen
import com.securevault.feature.auth.UnlockVaultScreen
import com.securevault.feature.backup.BackupRestoreScreen
import com.securevault.feature.settings.SecuritySettingsScreen
import com.securevault.feature.vault.DocumentScannerScreen
import com.securevault.feature.vault.VaultDashboardScreen
import com.securevault.feature.viewer.SecureFileViewerScreen
import dagger.hilt.android.AndroidEntryPoint
import javax.inject.Inject

private object AppRoutes {
    const val AUTH = "auth"
    const val VAULT = "vault"
    const val SCANNER = "scanner"
    const val VIEWER = "viewer/{itemId}"
    const val BACKUP = "backup"
    const val SETTINGS = "settings"

    fun viewerRoute(itemId: String): String = "viewer/$itemId"
}

@AndroidEntryPoint
class MainActivity : FragmentActivity() {

    @Inject
    lateinit var autoLockCoordinator: AutoLockCoordinator

    @Inject
    lateinit var sessionManager: VaultSessionManager

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        // Block screenshots, screen recording, display casting, and OS Recents snapshots
        window.setFlags(
            WindowManager.LayoutParams.FLAG_SECURE,
            WindowManager.LayoutParams.FLAG_SECURE
        )
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            setRecentsScreenshotEnabled(false)
        }

        enableEdgeToEdge()

        setContent {
            SecureVaultTheme {
                val isBackgrounded by autoLockCoordinator.isAppInBackground.collectAsStateWithLifecycle()
                val sessionState by sessionManager.sessionState.collectAsStateWithLifecycle()

                Box(modifier = Modifier.fillMaxSize()) {
                    SecureVaultNavGraph(sessionState = sessionState)

                    if (isBackgrounded) {
                        RecentsPrivacyShieldOverlay()
                    }
                }
            }
        }
    }

    override fun onUserInteraction() {
        super.onUserInteraction()
        autoLockCoordinator.onUserInteraction()
    }
}

@Composable
private fun SecureVaultNavGraph(
    sessionState: VaultSessionState
) {
    val navController = rememberNavController()

    LaunchedEffect(sessionState) {
        if (sessionState !is VaultSessionState.Unlocked) {
            navController.navigate(AppRoutes.AUTH) {
                popUpTo(0) { inclusive = true }
            }
        }
    }

    NavHost(
        navController = navController,
        startDestination = AppRoutes.AUTH
    ) {
        composable(AppRoutes.AUTH) {
            val authViewModel: AuthViewModel = hiltViewModel()
            val authState by authViewModel.uiState.collectAsStateWithLifecycle()

            val navigateToVault: () -> Unit = {
                navController.navigate(AppRoutes.VAULT) {
                    popUpTo(AppRoutes.AUTH) { inclusive = true }
                }
            }

            when (authState.mode) {
                AuthScreenMode.LOADING -> {
                    Box(Modifier.fillMaxSize(), contentAlignment = Alignment.Center) {
                        CircularProgressIndicator()
                    }
                }
                AuthScreenMode.ONBOARDING -> OnboardingFlowScreen(
                    state = authState,
                    viewModel = authViewModel,
                    onSetupComplete = navigateToVault
                )
                AuthScreenMode.LOCKED -> UnlockVaultScreen(
                    state = authState,
                    viewModel = authViewModel,
                    onUnlocked = navigateToVault
                )
                AuthScreenMode.RECOVERY_RESET -> RecoveryResetScreen(
                    state = authState,
                    viewModel = authViewModel,
                    onUnlocked = navigateToVault
                )
            }
        }

        composable(AppRoutes.VAULT) {
            VaultDashboardScreen(
                onOpenItem = { item -> navController.navigate(AppRoutes.viewerRoute(item.id)) },
                onOpenScanner = { navController.navigate(AppRoutes.SCANNER) },
                onOpenBackup = { navController.navigate(AppRoutes.BACKUP) },
                onOpenSettings = { navController.navigate(AppRoutes.SETTINGS) }
            )
        }

        composable(AppRoutes.SCANNER) {
            DocumentScannerScreen(onClose = { navController.popBackStack() })
        }

        composable(
            route = AppRoutes.VIEWER,
            arguments = listOf(navArgument("itemId") { type = NavType.StringType })
        ) { entry ->
            val itemId = entry.arguments?.getString("itemId").orEmpty()
            SecureFileViewerScreen(
                itemId = itemId,
                onBack = { navController.popBackStack() }
            )
        }

        composable(AppRoutes.BACKUP) {
            BackupRestoreScreen(onBack = { navController.popBackStack() })
        }

        composable(AppRoutes.SETTINGS) {
            SecuritySettingsScreen(onBack = { navController.popBackStack() })
        }
    }
}

@Composable
private fun RecentsPrivacyShieldOverlay() {
    Box(
        modifier = Modifier
            .fillMaxSize()
            .background(MaterialTheme.colorScheme.background),
        contentAlignment = Alignment.Center
    ) {
        Column(
            horizontalAlignment = Alignment.CenterHorizontally,
            verticalArrangement = Arrangement.spacedBy(12.dp)
        ) {
            Icon(
                imageVector = Icons.Default.Shield,
                contentDescription = null,
                tint = MaterialTheme.colorScheme.primary
            )
            Text(
                text = "SecureVault Locked",
                style = MaterialTheme.typography.titleMedium,
                color = MaterialTheme.colorScheme.onBackground
            )
        }
    }
}
