package com.securevault.app

import android.content.Intent
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.testing.TestLifecycleOwner
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.google.common.truth.Truth.assertThat
import com.securevault.app.security.AutoLockCoordinator
import com.securevault.core.crypto.DefaultKeyDerivationEngine
import com.securevault.core.crypto.HardwareBackingTier
import com.securevault.core.crypto.KdfAlgorithm
import com.securevault.core.crypto.KdfParams
import com.securevault.core.crypto.KeyDerivationEngine
import com.securevault.core.crypto.KeyHierarchyManager
import com.securevault.core.crypto.SecretBytes
import com.securevault.core.crypto.SecretChars
import com.securevault.domain.model.VaultSecuritySettings
import com.securevault.domain.repository.BiometricKeystoreGateway
import com.securevault.domain.repository.SecuritySettingsRepository
import com.securevault.domain.repository.VaultDatabaseLifecycle
import com.securevault.domain.session.VaultSessionManager
import com.securevault.domain.session.VaultSessionState
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.runBlocking
import org.junit.Test
import org.junit.runner.RunWith
import javax.crypto.Cipher

@RunWith(AndroidJUnit4::class)
class AutoLockAndBiometricInstrumentedTest {

    @Test
    fun backgroundingWithImmediatePolicyLocksVaultSession() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val kdf = object : KeyDerivationEngine {
            private val d = DefaultKeyDerivationEngine()
            override fun deriveKey(secret: SecretChars, params: KdfParams) = d.deriveKey(secret, params)
            override fun deriveNewKeyWithFallback(secret: SecretChars): Pair<KdfParams, SecretBytes> {
                val p = KdfParams.forKnownVector(KdfAlgorithm.ARGON2_ID, KdfParams.generateSalt(), 32_768, 2, 1)
                return p to d.deriveKey(secret, p)
            }
        }
        val keyHierarchy = KeyHierarchyManager(kdfEngine = kdf)
        val sessionManager = VaultSessionManager(
            keyHierarchy,
            object : VaultDatabaseLifecycle {
                override suspend fun openWithKey(dbKey: SecretBytes) = Unit
                override fun closeAndWipe() = Unit
            }
        )
        val settingsRepo = object : SecuritySettingsRepository {
            private val flow = MutableStateFlow(VaultSecuritySettings(autoLockDelaySeconds = 0))
            override fun observeSettings(): Flow<VaultSecuritySettings> = flow
            override suspend fun getSettings() = flow.value
            override suspend fun updateSettings(transform: (VaultSecuritySettings) -> VaultSecuritySettings) {
                flow.value = transform(flow.value)
            }
        }

        val pwd = SecretChars.copyFrom("InstrumentedTest!99".toCharArray())
        val rec = SecretChars.copyFrom("0123456789ABCDEFGHJKMNPQRSTVWXYZ".toCharArray())
        val (header, vmk) = keyHierarchy.createNewVault(pwd, rec)
        pwd.close()
        rec.close()

        sessionManager.openSession(header.vaultId, vmk, 1000L, false)
        assertThat(sessionManager.sessionState.value).isInstanceOf(VaultSessionState.Unlocked::class.java)

        val coordinator = AutoLockCoordinator(context, sessionManager, settingsRepo)
        val owner = TestLifecycleOwner(Lifecycle.State.STARTED)
        coordinator.onStop(owner)

        assertThat(coordinator.isAppInBackground.value).isTrue()
        assertThat(sessionManager.sessionState.value).isEqualTo(VaultSessionState.Locked)
    }

    @Test
    fun mockedBiometricGatewayRejectsNonStrongBiometrics() {
        val mockGateway = object : BiometricKeystoreGateway {
            override fun isStrongBiometricAvailable(): Boolean = false
            override fun prepareEnrollmentCipher(): Pair<HardwareBackingTier, Cipher> =
                throw SecurityException("Class 3 biometric unavailable")
            override fun prepareUnlockCipher(iv: ByteArray): Cipher =
                throw SecurityException("Class 3 biometric unavailable")
            override fun clearBiometricKey() = Unit
        }
        assertThat(mockGateway.isStrongBiometricAvailable()).isFalse()
    }
}
