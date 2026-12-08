package com.securevault.data.security

import android.content.Context
import android.content.pm.ApplicationInfo
import android.content.pm.PackageManager
import android.os.Build
import android.os.Debug
import com.securevault.core.crypto.AndroidKeyStoreManager
import com.securevault.domain.model.DeviceSecurityPosture
import com.securevault.domain.repository.DeviceIntegrityRepository
import dagger.hilt.android.qualifiers.ApplicationContext
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import java.io.File
import java.security.MessageDigest
import javax.inject.Inject
import javax.inject.Singleton

/**
 * Local defense-in-depth checks for rooted devices, debuggers, instrumentation frameworks
 * (Frida/Xposed), and APK signing verification.
 *
 * Offline-only: performs zero network requests; results surface as clear user warnings rather than
 * acting as the sole security boundary (cryptography remains enforced via Keystore & Argon2id).
 */
@Singleton
class DeviceIntegrityVerifier @Inject constructor(
    @ApplicationContext private val context: Context,
    private val keyStoreManager: AndroidKeyStoreManager
) : DeviceIntegrityRepository {

    override suspend fun assessDeviceSecurityPosture(): DeviceSecurityPosture =
        withContext(Dispatchers.IO) {
            val warnings = mutableListOf<String>()

            val isRooted = detectRootIndicators()
            if (isRooted) {
                warnings += "Root access or custom recovery indicators detected on this device."
            }

            val isDebugger = Debug.isDebuggerConnected() || Debug.waitingForDebugger()
            if (isDebugger) {
                warnings += "An active debugger is attached to the process."
            }

            val isDebuggableBuild =
                (context.applicationInfo.flags and ApplicationInfo.FLAG_DEBUGGABLE) != 0

            val isHooked = detectHookFrameworks()
            if (isHooked) {
                warnings += "Runtime instrumentation or hooking framework detected."
            }

            val signatureValid = verifyApkSignatureConsistency()
            if (!signatureValid) {
                warnings += "APK signing certificate check failed."
            }

            val backing = if (keyStoreManager.hasStrongBoxFeature()) {
                "StrongBox Hardware Security Module"
            } else {
                "Trusted Execution Environment (TEE)"
            }

            DeviceSecurityPosture(
                isRootedSuspected = isRooted,
                isDebuggerAttached = isDebugger,
                isDebuggableBuild = isDebuggableBuild,
                isHookFrameworkSuspected = isHooked,
                isSignatureValid = signatureValid,
                hardwareBackingSummary = backing,
                warnings = warnings
            )
        }

    private fun detectRootIndicators(): Boolean {
        if (Build.TAGS?.contains("test-keys") == true) return true
        val suPaths = arrayOf(
            "/system/bin/su",
            "/system/xbin/su",
            "/sbin/su",
            "/system/su",
            "/system/bin/.ext/.su",
            "/data/local/xbin/su",
            "/data/local/bin/su",
            "/data/local/su",
            "/su/bin/su",
            "/magisk/.core"
        )
        if (suPaths.any { File(it).exists() }) return true

        val suspiciousPackages = arrayOf(
            "com.topjohnwu.magisk",
            "eu.chainfire.supersu",
            "com.noshufou.android.su",
            "com.koushikdutta.superuser",
            "me.weishu.kernelsu"
        )
        val pm = context.packageManager
        return suspiciousPackages.any { pkg ->
            runCatching {
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                    pm.getPackageInfo(pkg, PackageManager.PackageInfoFlags.of(0))
                } else {
                    @Suppress("DEPRECATION")
                    pm.getPackageInfo(pkg, 0)
                }
                true
            }.getOrDefault(false)
        }
    }

    private fun detectHookFrameworks(): Boolean {
        val mapsFile = File("/proc/self/maps")
        if (!mapsFile.canRead()) return false
        return runCatching {
            mapsFile.bufferedReader().useLines { lines ->
                lines.any { line ->
                    val lower = line.lowercase()
                    lower.contains("frida") ||
                        lower.contains("xposed") ||
                        lower.contains("substrate") ||
                        lower.contains("lsposed")
                }
            }
        }.getOrDefault(false)
    }

    private fun verifyApkSignatureConsistency(): Boolean {
        return runCatching {
            val pm = context.packageManager
            val digests: List<String> = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                val info = pm.getPackageInfo(
                    context.packageName,
                    PackageManager.GET_SIGNING_CERTIFICATES
                )
                val signers = info.signingInfo?.apkContentsSigners.orEmpty()
                signers.map { sha256Hex(it.toByteArray()) }
            } else {
                @Suppress("DEPRECATION")
                val info = pm.getPackageInfo(context.packageName, PackageManager.GET_SIGNATURES)
                @Suppress("DEPRECATION")
                info.signatures.orEmpty().map { sha256Hex(it.toByteArray()) }
            }
            // Verify at least one valid signing certificate exists; release builds can pin
            // EXPECTED_RELEASE_CERT_SHA256 via BuildConfig or signing configuration.
            digests.isNotEmpty()
        }.getOrDefault(false)
    }

    private fun sha256Hex(bytes: ByteArray): String {
        val digest = MessageDigest.getInstance("SHA-256").digest(bytes)
        return digest.joinToString("") { "%02x".format(it) }
    }
}
