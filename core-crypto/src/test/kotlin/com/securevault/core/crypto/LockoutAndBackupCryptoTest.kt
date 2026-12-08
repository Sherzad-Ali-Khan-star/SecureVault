package com.securevault.core.crypto

import com.google.common.truth.Truth.assertThat
import org.junit.Assert.assertThrows
import org.junit.Test
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.security.SecureRandom
import javax.crypto.Mac
import javax.crypto.spec.SecretKeySpec

class LockoutAndBackupCryptoTest {

    private val testMacKey = ByteArray(32).also { SecureRandom().nextBytes(it) }
    private val testMacProvider = object : MacProvider {
        override fun computeHmacSha256(data: ByteArray): ByteArray {
            val mac = Mac.getInstance("HmacSHA256")
            mac.init(SecretKeySpec(testMacKey, "HmacSHA256"))
            return mac.doFinal(data)
        }

        override fun verifyHmacSha256(data: ByteArray, expectedMac: ByteArray): Boolean =
            SecureMemory.constantTimeEquals(computeHmacSha256(data), expectedMac)
    }

    @Test
    fun `exponential backoff follows 30s 1m 5m 15m 1h schedule and resists reboot`() {
        var state = LockoutState()
        val boot1 = 10
        var elapsed = 100_000L

        // Failures 1 & 2: no delay
        state = LockoutPolicy.recordPasswordFailure(state, elapsed, boot1)
        assertThat(state.remainingLockoutMs(elapsed, boot1)).isEqualTo(0L)
        state = LockoutPolicy.recordPasswordFailure(state, elapsed, boot1)
        assertThat(state.remainingLockoutMs(elapsed, boot1)).isEqualTo(0L)

        // Failure 3: 30s
        state = LockoutPolicy.recordPasswordFailure(state, elapsed, boot1)
        assertThat(state.remainingLockoutMs(elapsed, boot1)).isEqualTo(30_000L)

        // Failure 4: 1m
        elapsed += 30_000L
        state = LockoutPolicy.recordPasswordFailure(state, elapsed, boot1)
        assertThat(state.remainingLockoutMs(elapsed, boot1)).isEqualTo(60_000L)

        // Simulate device reboot (bootCount increments, elapsedRealtime resets to 2_000L)
        val boot2 = 11
        val rebootedElapsed = 2_000L
        val normalizedAfterReboot = LockoutPolicy.normalizeForClockAndBoot(state, rebootedElapsed, boot2)
        assertThat(normalizedAfterReboot.remainingLockoutMs(rebootedElapsed, boot2)).isEqualTo(60_000L)

        // Continue failing through 5m, 15m, 1h
        val s5 = LockoutPolicy.recordPasswordFailure(normalizedAfterReboot, rebootedElapsed + 60_000L, boot2)
        assertThat(s5.remainingLockoutMs(rebootedElapsed + 60_000L, boot2)).isEqualTo(300_000L)

        val s6 = LockoutPolicy.recordPasswordFailure(s5, rebootedElapsed + 360_000L, boot2)
        assertThat(s6.remainingLockoutMs(rebootedElapsed + 360_000L, boot2)).isEqualTo(900_000L)

        val s7 = LockoutPolicy.recordPasswordFailure(s6, rebootedElapsed + 1_260_000L, boot2)
        assertThat(s7.remainingLockoutMs(rebootedElapsed + 1_260_000L, boot2)).isEqualTo(3_600_000L)
    }

    @Test
    fun `biometric unlock is blocked after reboot, timeout, or 5 failed attempts`() {
        val boot = 5
        val unlockedState = LockoutPolicy.recordPasswordSuccess(
            LockoutState(),
            nowElapsedMs = 10_000L,
            nowEpochMs = 1_700_000_000_000L,
            currentBootCount = boot
        )

        // Permitted shortly after password unlock on same boot
        assertThat(
            LockoutPolicy.isBiometricUnlockPermitted(
                state = unlockedState,
                nowElapsedMs = 20_000L,
                nowEpochMs = 1_700_000_600_000L,
                currentBootCount = boot,
                maxBiometricIntervalHours = 24
            )
        ).isTrue()

        // Blocked after reboot
        assertThat(
            LockoutPolicy.isBiometricUnlockPermitted(
                state = unlockedState,
                nowElapsedMs = 5_000L,
                nowEpochMs = 1_700_000_600_000L,
                currentBootCount = boot + 1,
                maxBiometricIntervalHours = 24
            )
        ).isFalse()

        // Blocked after N hours
        assertThat(
            LockoutPolicy.isBiometricUnlockPermitted(
                state = unlockedState,
                nowElapsedMs = 100_000_000L,
                nowEpochMs = 1_700_000_000_000L + (25 * 3_600_000L),
                currentBootCount = boot,
                maxBiometricIntervalHours = 24
            )
        ).isFalse()

        // Blocked after 5 failed biometric attempts
        var bioFailed = unlockedState
        repeat(5) {
            bioFailed = LockoutPolicy.recordBiometricFailure(bioFailed, 20_000L + it, boot)
        }
        assertThat(
            LockoutPolicy.isBiometricUnlockPermitted(
                state = bioFailed,
                nowElapsedMs = 25_000L,
                nowEpochMs = 1_700_000_600_000L,
                currentBootCount = boot,
                maxBiometricIntervalHours = 24
            )
        ).isFalse()
    }

    @Test
    fun `lockout codec detects tampering and fails closed to max lockout`() {
        val codec = LockoutStateCodec(testMacProvider)
        val clean = LockoutState(failedPasswordAttempts = 1, lastBootCount = 3)
        val encoded = codec.encode(clean)
        val decoded = codec.decodeAndVerify(encoded, 50_000L, 3)
        assertThat(decoded).isEqualTo(clean)

        // Tamper with failedAttempts byte in payload
        val tampered = encoded.copyOf().apply { this[2] = 0 }
        val fallback = codec.decodeAndVerify(tampered, 50_000L, 3)
        assertThat(fallback.tamperedDetected).isTrue()
        assertThat(fallback.failedPasswordAttempts).isAtLeast(7)
        assertThat(fallback.remainingLockoutMs(50_000L, 3)).isEqualTo(3_600_000L)
    }

    @Test
    fun `backup archive encrypts, validates integrity before decrypting, and rejects tampering`() {
        val fastKdf = object : KeyDerivationEngine {
            private val delegate = DefaultKeyDerivationEngine()
            override fun deriveKey(secret: SecretChars, params: KdfParams): SecretBytes =
                delegate.deriveKey(secret, params)

            override fun deriveNewKeyWithFallback(secret: SecretChars): Pair<KdfParams, SecretBytes> {
                val salt = KdfParams.generateSalt()
                val params = KdfParams.forKnownVector(KdfAlgorithm.ARGON2_ID, salt, 32_768, 2, 1)
                return params to delegate.deriveKey(secret, params)
            }
        }
        val backupCrypto = BackupArchiveCrypto(fastKdf)
        val passphrase = SecretChars.copyFrom("BackupArchivePass#99".toCharArray())
        val wrongPassphrase = SecretChars.copyFrom("WrongArchivePass#99".toCharArray())
        val payload = ByteArray(150_000).also { SecureRandom().nextBytes(it) }

        passphrase.use { pass ->
            wrongPassphrase.use { wrong ->
                val out = ByteArrayOutputStream()
                val header = backupCrypto.encryptBackup(
                    backupPassphrase = pass,
                    vaultId = "vault-backup-test",
                    createdAtEpochMs = 1_750_000_000_000L,
                    plaintextArchiveInput = ByteArrayInputStream(payload),
                    encryptedArchiveOutput = out
                )
                val archiveBytes = out.toByteArray()

                // Valid restore
                val restoredOut = ByteArrayOutputStream()
                val restoredHeader = backupCrypto.verifyAndDecryptBackup(
                    backupPassphrase = pass,
                    openArchiveStream = { ByteArrayInputStream(archiveBytes) },
                    totalArchiveLengthBytes = archiveBytes.size.toLong(),
                    plaintextArchiveOutput = restoredOut
                )
                assertThat(restoredHeader).isEqualTo(header)
                assertThat(restoredOut.toByteArray()).isEqualTo(payload)

                // Wrong passphrase must fail HMAC before touching output
                val wrongOut = ByteArrayOutputStream()
                assertThrows(InvalidPassphraseException::class.java) {
                    backupCrypto.verifyAndDecryptBackup(
                        backupPassphrase = wrong,
                        openArchiveStream = { ByteArrayInputStream(archiveBytes) },
                        totalArchiveLengthBytes = archiveBytes.size.toLong(),
                        plaintextArchiveOutput = wrongOut
                    )
                }
                assertThat(wrongOut.size()).isEqualTo(0)

                // Tampered payload byte must fail HMAC before touching output
                val tampered = archiveBytes.copyOf().apply {
                    this[size / 2] = (this[size / 2].toInt() xor 0xFF).toByte()
                }
                val tamperedOut = ByteArrayOutputStream()
                assertThrows(InvalidPassphraseException::class.java) {
                    backupCrypto.verifyAndDecryptBackup(
                        backupPassphrase = pass,
                        openArchiveStream = { ByteArrayInputStream(tampered) },
                        totalArchiveLengthBytes = tampered.size.toLong(),
                        plaintextArchiveOutput = tamperedOut
                    )
                }
                assertThat(tamperedOut.size()).isEqualTo(0)
            }
        }
    }
}
