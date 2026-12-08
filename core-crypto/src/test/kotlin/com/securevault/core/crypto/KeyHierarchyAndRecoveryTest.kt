package com.securevault.core.crypto

import com.google.common.truth.Truth.assertThat
import org.junit.Assert.assertThrows
import org.junit.Test
import java.security.SecureRandom
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.spec.GCMParameterSpec

class KeyHierarchyAndRecoveryTest {

    // Fast test KDF engine to keep unit tests fast while preserving real Argon2id logic
    private val fastTestKdfEngine = object : KeyDerivationEngine {
        private val delegate = DefaultKeyDerivationEngine()
        override fun deriveKey(secret: SecretChars, params: KdfParams): SecretBytes =
            delegate.deriveKey(secret, params)

        override fun deriveNewKeyWithFallback(secret: SecretChars): Pair<KdfParams, SecretBytes> {
            val salt = KdfParams.generateSalt()
            val params = KdfParams.forKnownVector(KdfAlgorithm.ARGON2_ID, salt, 32_768, 2, 1)
            return params to delegate.deriveKey(secret, params)
        }
    }

    private val keyHierarchy = KeyHierarchyManager(kdfEngine = fastTestKdfEngine)

    @Test
    fun `vault creation allows unlock with password and recovery key yielding identical VMK and DB key`() {
        val password = SecretChars.copyFrom("MyStr0ng!VaultPass".toCharArray())
        val recoveryKey = RecoveryKeyGenerator.generate()

        password.use { pwd ->
            recoveryKey.use { rec ->
                val (header, initialVmk) = keyHierarchy.createNewVault(pwd, rec)
                val unlockedByPwd = keyHierarchy.unlockWithPassword(header, pwd)
                val unlockedByRec = keyHierarchy.unlockWithRecoveryKey(header, rec)

                try {
                    val dbKey1 = keyHierarchy.deriveSqlCipherKey(initialVmk, header.vaultId)
                    val dbKey2 = keyHierarchy.deriveSqlCipherKey(unlockedByPwd, header.vaultId)
                    val dbKey3 = keyHierarchy.deriveSqlCipherKey(unlockedByRec, header.vaultId)

                    try {
                        dbKey1.useRaw { k1 ->
                            dbKey2.useRaw { k2 ->
                                dbKey3.useRaw { k3 ->
                                    assertThat(k1).isEqualTo(k2)
                                    assertThat(k1).isEqualTo(k3)
                                }
                            }
                        }
                    } finally {
                        dbKey1.close()
                        dbKey2.close()
                        dbKey3.close()
                    }
                } finally {
                    initialVmk.close()
                    unlockedByPwd.close()
                    unlockedByRec.close()
                }
            }
        }
    }

    @Test
    fun `password rotation re-wraps VMK only and preserves existing wrapped file keys`() {
        val oldPwd = SecretChars.copyFrom("InitialVaultPass#1".toCharArray())
        val newPwd = SecretChars.copyFrom("RotatedVaultPass#2".toCharArray())
        val recoveryKey = RecoveryKeyGenerator.generate()

        oldPwd.use { p1 ->
            newPwd.use { p2 ->
                recoveryKey.use { rec ->
                    val (header, vmk) = keyHierarchy.createNewVault(p1, rec)
                    val fileId = "doc-uuid-123"
                    val fdk = keyHierarchy.generateFileDataKey()
                    val wrappedFdk = keyHierarchy.wrapFileDataKey(vmk, fileId, 1, fdk)

                    val rotatedHeaderBytes = keyHierarchy.rotatePassword(header, vmk, p2).serialize()
                    val rotatedHeader = VaultKeyHeader.deserialize(rotatedHeaderBytes)
                    vmk.close()

                    // Old password must fail
                    assertThrows(InvalidPassphraseException::class.java) {
                        keyHierarchy.unlockWithPassword(rotatedHeader, p1)
                    }

                    // New password unlocks VMK and unwraps the old file key without file re-encryption
                    keyHierarchy.unlockWithPassword(rotatedHeader, p2).use { newVmk ->
                        keyHierarchy.unwrapFileDataKey(newVmk, fileId, 1, wrappedFdk).use { unwrappedFdk ->
                            fdk.useKeyBytes { orig ->
                                unwrappedFdk.useKeyBytes { dec ->
                                    orig.useRaw { o ->
                                        dec.useRaw { d -> assertThat(o).isEqualTo(d) }
                                    }
                                }
                            }
                        }
                    }
                    fdk.close()
                }
            }
        }
    }

    @Test
    fun `biometric slot wraps and unwraps VMK via authenticated cipher`() {
        val pwd = SecretChars.copyFrom("BioTestMasterPass99".toCharArray())
        val rec = RecoveryKeyGenerator.generate()
        val aesKey = KeyGenerator.getInstance("AES").apply { init(256, SecureRandom()) }.generateKey()

        pwd.use { p ->
            rec.use { r ->
                val (header, vmk) = keyHierarchy.createNewVault(p, r)
                try {
                    val encCipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                        init(Cipher.ENCRYPT_MODE, aesKey)
                    }
                    val bioHeader = keyHierarchy.enableBiometricSlot(header, vmk, encCipher)
                    val iv = requireNotNull(bioHeader.biometricSlot?.iv)

                    val decCipher = Cipher.getInstance("AES/GCM/NoPadding").apply {
                        init(Cipher.DECRYPT_MODE, aesKey, GCMParameterSpec(128, iv))
                    }
                    keyHierarchy.unlockWithBiometric(bioHeader, decCipher).use { bioVmk ->
                        keyHierarchy.deriveSqlCipherKey(vmk, header.vaultId).use { k1 ->
                            keyHierarchy.deriveSqlCipherKey(bioVmk, header.vaultId).use { k2 ->
                                k1.useRaw { b1 -> k2.useRaw { b2 -> assertThat(b1).isEqualTo(b2) } }
                            }
                        }
                    }
                } finally {
                    vmk.close()
                }
            }
        }
    }

    @Test
    fun `recovery key generator creates valid 32 char Crockford key and detects typos`() {
        RecoveryKeyGenerator.generate().use { generated ->
            RecoveryKeyGenerator.formatGrouped(generated).use { grouped ->
                grouped.useChars { chars ->
                    assertThat(chars.count { it == '-' }).isEqualTo(7)

                    // Valid normalization with spaces and lowercase
                    val normalized = RecoveryKeyGenerator.normalizeAndValidate(
                        chars.map { it.lowercaseChar() }.toCharArray()
                    )
                    assertThat(normalized).isNotNull()
                    normalized?.use { norm ->
                        generated.useChars { orig ->
                            norm.useChars { n ->
                                assertThat(SecureMemory.constantTimeEquals(orig, n)).isTrue()
                            }
                        }
                    }

                    // Single-character typo must fail CRC-10 check
                    val typo = chars.copyOf()
                    typo[0] = if (typo[0] == 'A') 'B' else 'A'
                    assertThat(RecoveryKeyGenerator.normalizeAndValidate(typo)).isNull()
                }
            }
        }
    }

    @Test
    fun `password strength evaluator enforces min length and rejects common passwords`() {
        val tooShort = PasswordStrengthEvaluator.evaluate("Short1!".toCharArray())
        assertThat(tooShort.meetsMinimumPolicy).isFalse()
        assertThat(tooShort.level).isEqualTo(PasswordStrengthLevel.TOO_SHORT)

        val common = PasswordStrengthEvaluator.evaluate("Password123".toCharArray())
        assertThat(common.meetsMinimumPolicy).isFalse()
        assertThat(common.level).isEqualTo(PasswordStrengthLevel.COMMON_OR_WEAK)

        val monotonic = PasswordStrengthEvaluator.evaluate("abcdefghijkl".toCharArray())
        assertThat(monotonic.meetsMinimumPolicy).isFalse()

        val strong = PasswordStrengthEvaluator.evaluate("T7!kP9#mQx2@Wz4$".toCharArray())
        assertThat(strong.meetsMinimumPolicy).isTrue()
        assertThat(strong.level).isAnyOf(PasswordStrengthLevel.STRONG, PasswordStrengthLevel.VERY_STRONG)
    }
}
