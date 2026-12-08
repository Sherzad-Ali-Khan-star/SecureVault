package com.securevault.core.crypto

/**
 * Base exception for cryptographic failures.
 *
 * Security invariant: Exception messages must NEVER include file names, paths, passphrases,
 * recovery keys, salts, or raw key bytes.
 */
sealed class CryptoException(
    message: String,
    cause: Throwable? = null
) : SecurityException(message, cause)

class InvalidPassphraseException : CryptoException("Authentication failed: invalid credentials.")

class IntegrityCheckFailedException(
    cause: Throwable? = null
) : CryptoException("Cryptographic integrity verification failed.", cause)

class KeystoreInvalidatedException(
    cause: Throwable? = null
) : CryptoException("Biometric Keystore key was invalidated and must be re-enrolled.", cause)

class KeystoreUnavailableException(
    cause: Throwable? = null
) : CryptoException("Hardware Keystore is unavailable.", cause)

class UnsupportedKdfParametersException(
    reason: String
) : CryptoException("Unsupported KDF parameters: $reason")

class MalformedEnvelopeException(
    reason: String
) : CryptoException("Malformed cryptographic envelope: $reason")

class KeyDestroyedException : CryptoException("Cryptographic key material has already been wiped.")
