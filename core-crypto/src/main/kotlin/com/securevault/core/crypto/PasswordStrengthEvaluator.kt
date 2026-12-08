package com.securevault.core.crypto

import java.nio.ByteBuffer
import java.nio.CharBuffer
import java.nio.charset.StandardCharsets
import java.security.MessageDigest

enum class PasswordStrengthLevel {
    TOO_SHORT,
    COMMON_OR_WEAK,
    FAIR,
    STRONG,
    VERY_STRONG
}

data class PasswordAssessment(
    val level: PasswordStrengthLevel,
    val score: Int, // 0..100
    val meetsMinimumPolicy: Boolean,
    val estimatedEntropyBits: Double,
    val rejectionReason: String?
)

/**
 * Evaluates Master Password strength strictly on [CharArray] without creating [String] objects.
 */
object PasswordStrengthEvaluator {

    const val MIN_PASSWORD_LENGTH = 10
    const val MAX_PASSWORD_LENGTH = 256
    const val MIN_BIOMETRIC_FALLBACK_SCORE = 50

    // SHA-256 64-bit prefixes (lowercase UTF-8) of common breached / predictable passwords >= 10 chars
    private val COMMON_PASSWORD_HASH_PREFIXES: Set<ULong> = setOf(
        0x5e884898da280471UL, // password
        0xb3d17ebbe4f2b75dUL, // password12
        0xef92b778bafe771eUL, // password123
        0xb9c950640e1b3740UL, // password1234
        0xc775e7b757ede630UL, // 1234567890
        0x254aa248acb47dd6UL, // 12345678901
        0x84d89877f0d4041eUL, // 0123456789
        0x7619ee8cea49187fUL, // 9876543210
        0x17f80754644d33acUL, // qwerty1234
        0x9a900403ac313ba2UL, // qwertyuiop
        0x9b0eb22aef89516dUL, // letmein123
        0x41e5653fc7aeb894UL, // admin12345
        0x4194d1706ed1f408UL, // administrator
        0xa68349561396ec26UL, // welcome123
        0x60673c6c0bd6de52UL, // iloveyou12
        0x762daeeccf4aee20UL, // sunshine12
        0xe76ef5923a42fe22UL, // princess12
        0x5ace4981999e9122UL, // football12
        0x421e6d60ea8fa984UL, // monkey1234
        0x6968fd41cd89f4b4UL, // dragon1234
        0x9bc7d305917ebe5aUL, // master1234
        0xb117ef94c554ede1UL, // abc1234567
        0x50ca96351113ff86UL, // passw0rd12
        0x0586025c54768348UL, // p@ssw0rd12
        0x28b84d6242b7e885UL, // trustno123
        0x361cacac77509104UL, // securevault
        0x3cebb057b0b49e5eUL, // changeme12
        0xcbf06754df2f70ddUL, // default123
        0x523fe4388da34bcaUL, // zaq12wsxcd
        0xd2d02ea74de2c9faUL, // 1111111111
        0x84d9c4b849506b6dUL, // 0000000000
        0xbf2cb58a68f684d9UL  // aaaaaaaaaa
    )

    fun evaluate(password: CharArray): PasswordAssessment {
        if (password.size < MIN_PASSWORD_LENGTH) {
            return PasswordAssessment(
                level = PasswordStrengthLevel.TOO_SHORT,
                score = (password.size * 3).coerceAtMost(29),
                meetsMinimumPolicy = false,
                estimatedEntropyBits = 0.0,
                rejectionReason = "Password must be at least $MIN_PASSWORD_LENGTH characters."
            )
        }
        if (password.size > MAX_PASSWORD_LENGTH) {
            return PasswordAssessment(
                level = PasswordStrengthLevel.COMMON_OR_WEAK,
                score = 0,
                meetsMinimumPolicy = false,
                estimatedEntropyBits = 0.0,
                rejectionReason = "Password exceeds maximum supported length."
            )
        }

        if (isCommonOrRepeating(password)) {
            return PasswordAssessment(
                level = PasswordStrengthLevel.COMMON_OR_WEAK,
                score = 15,
                meetsMinimumPolicy = false,
                estimatedEntropyBits = 16.0,
                rejectionReason = "This password is too common or predictable."
            )
        }

        var hasLower = false
        var hasUpper = false
        var hasDigit = false
        var hasSymbol = false
        val uniqueChars = HashSet<Char>(password.size)

        for (c in password) {
            uniqueChars.add(c)
            when {
                c in 'a'..'z' -> hasLower = true
                c in 'A'..'Z' -> hasUpper = true
                c in '0'..'9' -> hasDigit = true
                else -> hasSymbol = true
            }
        }

        var poolSize = 0
        if (hasLower) poolSize += 26
        if (hasUpper) poolSize += 26
        if (hasDigit) poolSize += 10
        if (hasSymbol) poolSize += 32
        if (poolSize == 0) poolSize = 26

        val uniqueRatio = uniqueChars.size.toDouble() / password.size.toDouble()
        val rawEntropy = password.size * kotlin.math.log2(poolSize.toDouble())
        val adjustedEntropy = rawEntropy * (0.5 + 0.5 * uniqueRatio)

        val classCount = listOf(hasLower, hasUpper, hasDigit, hasSymbol).count { it }
        if (uniqueChars.size < 4 || (classCount == 1 && password.size < 14)) {
            return PasswordAssessment(
                level = PasswordStrengthLevel.COMMON_OR_WEAK,
                score = 25,
                meetsMinimumPolicy = false,
                estimatedEntropyBits = adjustedEntropy,
                rejectionReason = "Use a mix of character types or a longer passphrase."
            )
        }

        val score = when {
            adjustedEntropy >= 80.0 -> 95
            adjustedEntropy >= 65.0 -> 80
            adjustedEntropy >= 50.0 -> 65
            else -> 48
        }.coerceIn(0, 100)

        val level = when {
            score >= 85 -> PasswordStrengthLevel.VERY_STRONG
            score >= 65 -> PasswordStrengthLevel.STRONG
            else -> PasswordStrengthLevel.FAIR
        }

        return PasswordAssessment(
            level = level,
            score = score,
            meetsMinimumPolicy = true,
            estimatedEntropyBits = adjustedEntropy,
            rejectionReason = null
        )
    }

    private fun isCommonOrRepeating(password: CharArray): Boolean {
        // Check all identical characters or simple monotonic ASCII runs
        var allSame = true
        var monotonicAsc = true
        var monotonicDesc = true
        for (i in 1 until password.size) {
            if (password[i] != password[0]) allSame = false
            if (password[i].code != password[i - 1].code + 1) monotonicAsc = false
            if (password[i].code != password[i - 1].code - 1) monotonicDesc = false
        }
        if (allSame || monotonicAsc || monotonicDesc) return true

        // Hash lowercased password into wipeable buffer without creating String
        val lower = CharArray(password.size)
        var utf8Bytes: ByteArray? = null
        return try {
            for (i in password.indices) {
                lower[i] = password[i].lowercaseChar()
            }
            val encoded = StandardCharsets.UTF_8.encode(CharBuffer.wrap(lower))
            utf8Bytes = ByteArray(encoded.remaining())
            encoded.get(utf8Bytes)
            if (encoded.hasArray()) {
                SecureMemory.wipe(encoded.array())
            }
            val digest = MessageDigest.getInstance("SHA-256").digest(utf8Bytes)
            val prefix = ByteBuffer.wrap(digest, 0, 8).long.toULong()
            COMMON_PASSWORD_HASH_PREFIXES.contains(prefix)
        } finally {
            SecureMemory.wipe(lower)
            SecureMemory.wipe(utf8Bytes)
        }
    }
}
