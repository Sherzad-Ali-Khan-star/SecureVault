package com.securevault.core.crypto

import java.security.SecureRandom

/**
 * Generates and validates 32-character Crockford Base32 Recovery Keys directly inside [CharArray]
 * buffers without creating immutable [String] instances.
 *
 * Structure: 30 CSPRNG Crockford Base32 chars (150 bits entropy) + 2 CRC-10 checksum chars = 32 chars.
 * Formatted as 8 groups of 4: `XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX-XXXX`.
 */
object RecoveryKeyGenerator {

    private val ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ".toCharArray()
    private const val PAYLOAD_CHARS = 30
    private const val CHECKSUM_CHARS = 2
    const val CANONICAL_LENGTH = PAYLOAD_CHARS + CHECKSUM_CHARS // 32

    fun generate(secureRandom: SecureRandom = SecureRandom()): SecretChars {
        val canonical = CharArray(CANONICAL_LENGTH)
        val randomBytes = ByteArray(PAYLOAD_CHARS)
        try {
            // Rejection sampling to avoid modulo bias on 32-symbol alphabet (256 % 32 == 0 anyway, uniform!)
            secureRandom.nextBytes(randomBytes)
            for (i in 0 until PAYLOAD_CHARS) {
                canonical[i] = ALPHABET[randomBytes[i].toInt() and 0x1F]
            }
            val checksum = computeChecksum(canonical, PAYLOAD_CHARS)
            canonical[PAYLOAD_CHARS] = ALPHABET[(checksum ushr 5) and 0x1F]
            canonical[PAYLOAD_CHARS + 1] = ALPHABET[checksum and 0x1F]
            return SecretChars.adopt(canonical)
        } finally {
            SecureMemory.wipe(randomBytes)
        }
    }

    /**
     * Formats a canonical 32-character [SecretChars] into hyphen-separated 4-char groups
     * inside a new [SecretChars] buffer for one-time display.
     */
    fun formatGrouped(canonical: SecretChars): SecretChars {
        return canonical.useChars { src ->
            require(src.size == CANONICAL_LENGTH) { "Invalid recovery key length" }
            val formatted = CharArray(CANONICAL_LENGTH + 7)
            var outIdx = 0
            for (i in 0 until CANONICAL_LENGTH) {
                if (i > 0 && i % 4 == 0) {
                    formatted[outIdx++] = '-'
                }
                formatted[outIdx++] = src[i]
            }
            SecretChars.adopt(formatted)
        }
    }

    /**
     * Normalizes user-entered recovery key characters (strips spaces/hyphens, uppercases, maps
     * unambiguous Crockford aliases O->0, I/L->1) and validates the 10-bit checksum.
     *
     * Returns null if format or checksum is invalid (without running expensive Argon2id).
     */
    fun normalizeAndValidate(userInput: CharArray): SecretChars? {
        val buffer = CharArray(CANONICAL_LENGTH)
        var count = 0
        for (ch in userInput) {
            if (ch == '-' || ch == ' ' || ch == '\n' || ch == '\r' || ch == '\t') {
                continue
            }
            if (count >= CANONICAL_LENGTH) {
                SecureMemory.wipe(buffer)
                return null
            }
            val mapped = normalizeChar(ch)
            if (mapped == '\u0000') {
                SecureMemory.wipe(buffer)
                return null
            }
            buffer[count++] = mapped
        }

        if (count != CANONICAL_LENGTH) {
            SecureMemory.wipe(buffer)
            return null
        }

        val expectedChecksum = computeChecksum(buffer, PAYLOAD_CHARS)
        val c0 = indexOfSymbol(buffer[PAYLOAD_CHARS])
        val c1 = indexOfSymbol(buffer[PAYLOAD_CHARS + 1])
        val actualChecksum = (c0 shl 5) or c1

        if (expectedChecksum != actualChecksum) {
            SecureMemory.wipe(buffer)
            return null
        }

        return SecretChars.adopt(buffer)
    }

    private fun normalizeChar(raw: Char): Char {
        val upper = raw.uppercaseChar()
        val mapped = when (upper) {
            'O' -> '0'
            'I', 'L' -> '1'
            else -> upper
        }
        return if (indexOfSymbol(mapped) >= 0) mapped else '\u0000'
    }

    private fun indexOfSymbol(c: Char): Int {
        for (i in ALPHABET.indices) {
            if (ALPHABET[i] == c) return i
        }
        return -1
    }

    private fun computeChecksum(chars: CharArray, length: Int): Int {
        // 10-bit polynomial checksum over 5-bit Crockford symbol values
        var crc = 0x3FF
        for (i in 0 until length) {
            val v = indexOfSymbol(chars[i])
            crc = ((crc shl 5) xor v) and 0x3FF
            if ((crc and 0x200) != 0) {
                crc = crc xor 0x15D
            }
        }
        return crc and 0x3FF
    }
}
