# SecureVault Cryptography Design & Key Hierarchy

**Module:** `:core-crypto`  
**Algorithms:** Argon2id (RFC 9106), PBKDF2-HMAC-SHA256 (fallback), AES-256-GCM, Google Tink `AesGcmHkdfStreaming` (`AES256_GCM_HKDF_1MB`), HMAC-SHA256, HKDF-SHA256 (RFC 5869)

---

## 1. Key Hierarchy Diagram

```text
+-----------------------------------------------------------------------------------+
|                              USER AUTHENTICATION FACTORS                          |
+---------------------------+---------------------------+---------------------------+
|   Master Password         |   32-Char Recovery Key    |   Biometric (Class 3)     |
|   (CharArray, min 10 ch)  |   (160-bit CSPRNG entropy)|   BiometricPrompt +       |
|   [Zeroed after KDF]      |   [Shown once, zeroed]    |   CryptoObject            |
+-------------+-------------+-------------+-------------+-------------+-------------+
              |                           |                           |
              v                           v                           v
+---------------------------+ +---------------------------+ +-----------------------+
| Argon2id KDF              | | Argon2id KDF              | | Android Keystore      |
| m=65536 KiB, t=3, p=1     | | m=65536 KiB, t=3, p=1     | | StrongBox -> TEE      |
| 16-byte random salt       | | 16-byte random salt       | | AES-256-GCM           |
| (PBKDF2 600k fallback)    | |                           | | BIOMETRIC_STRONG      |
+-------------+-------------+ +-------------+-------------+ | Invalidated on enroll |
              |                             |               +-----------+-----------+
              v                             v                           |
+---------------------------+ +---------------------------+             |
| Password-Derived Key      | | Recovery-Derived Key      |             |
| (PDK, 256-bit)            | | (RKDK, 256-bit)           |             |
+-------------+-------------+ +-------------+-------------+             |
              |                             |                           |
              | AES-256-GCM Wrap            | AES-256-GCM Wrap          | AES-256-GCM Wrap
              | AAD: "SV1|SLOT|PWD"         | AAD: "SV1|SLOT|REC"       | (Hardware-bound)
              v                             v                           v
+-----------------------------------------------------------------------------------+
|                      VAULT MASTER KEY (VMK, 256-bit CSPRNG)                       |
|             Held in memory ONLY while unlocked; wiped immediately on lock         |
+-----------------------+-----------------------------------+-----------------------+
                        |                                   |
                        | HKDF-SHA256 (domain separation)   | AES-256-GCM Wrap
                        v                                   | AAD: fileId || keyVer
        +-------------------------------+                   v
        | Database Key (DBK, 256-bit)   |   +---------------------------------------+
        | Info: "SecureVault-SQLCipher" |   | File Data Key (FDK_i, 256-bit CSPRNG) |
        | -> SQLCipher Room Passphrase  |   | Unique per file                       |
        +-------------------------------+   +-------------------+-------------------+
                                                                |
                        +---------------------------------------+-------------------+
                        |                                                           |
                        v                                                           v
        +---------------------------------------+   +---------------------------------------+
        | Blob Streaming Encryption             |   | Thumbnail / Metadata AEAD             |
        | Tink AesGcmHkdfStreaming              |   | Tink AesGcmHkdfStreaming / AES-GCM    |
        | 1 MB chunks, HKDF-SHA256              |   | 64 KB chunks / single AEAD frame      |
        | AAD: "SV1|BLOB|" + fileId             |   | AAD: "SV1|THUMB|" + fileId            |
        +---------------------------------------+   +---------------------------------------+
```

---

## 2. Envelope Encryption & Key Rotation

1. **Vault Master Key (VMK):**
   - Generated once during onboarding using `java.security.SecureRandom` (32 bytes / 256 bits).
   - Never written to disk in plaintext. Stored strictly as wrapped envelopes (`WrappedVmkSlot`) in an authenticated vault header.
2. **Independent Wrap Slots:**
   - **Slot `PASSWORD`:** VMK encrypted under the 256-bit `PDK` via AES-256-GCM (random 12-byte IV, AAD `"SV1|SLOT|PASSWORD|v1"`).
   - **Slot `RECOVERY`:** VMK encrypted under the 256-bit `RKDK` via AES-256-GCM (random 12-byte IV, AAD `"SV1|SLOT|RECOVERY|v1"`).
   - **Slot `BIOMETRIC_KEYSTORE` (optional):** VMK encrypted directly inside Android Keystore (`StrongBox` preferred, `TEE` fallback) using a hardware-bound AES-256-GCM key requiring `AUTH_BIOMETRIC_STRONG` per operation (`validityDuration = 0`).
3. **Instant Key Rotation / Password Change:**
   - Changing the Master Password or recovering via the Recovery Key unwraps the `VMK` into memory, generates a fresh 16-byte salt and `PDK`, and overwrites **only** the `PASSWORD` wrap slot (and re-wraps `BIOMETRIC_KEYSTORE` if enabled).
   - **Zero file re-encryption** is needed for password changes, preventing multi-gigabyte IO stalls and partial-rotation corruption risks.
4. **Per-File Data Keys (FDK) & Crypto-Shredding:**
   - Every imported file receives a unique 256-bit `FDK` wrapped by the `VMK` with AAD `fileId (UTF-8) || keyVersion`.
   - Permanent deletion destroys the wrapped `FDK` row in SQLCipher and overwrites + deletes the UUID ciphertext blob. Without the `FDK`, any residual flash blocks are computationally indistinguishable from random noise.

---

## 3. Streaming File Encryption (Tink `AesGcmHkdfStreaming`)

- **Cipher:** Google Tink `AesGcmHkdfStreaming` (`keySize = 32 bytes`, `derivedKeySize = 32 bytes`, `HKDF-SHA256`, `ciphertextSegmentSize = 1,048,576 bytes` [1 MiB]).
- **Nonce Uniqueness:** Every stream header embeds a fresh 32-byte random salt and 7-byte random `noncePrefix`. Each segment `i` derives its 12-byte GCM nonce deterministically from `noncePrefix || uint32_be(i) || isLastSegmentFlag(1 byte)`. Nonce reuse is impossible even across trillions of segments, and each file also has an independent 256-bit `FDK`.
- **Tamper, Reorder, Truncation & Swap Prevention:**
  - **Associated Data (AAD):** `"SV1|BLOB|" + fileId` (or `"SV1|THUMB|" + fileId`) is passed to Tink's `newEncryptingStream` / `newDecryptingStream` / `newSeekableDecryptingChannel`. Tink mixes the AAD into the HKDF subkey derivation.
  - **Reordering chunks:** Segment `i` moved to position `j` fails GCM tag verification because the expected segment counter `j` is part of the GCM nonce.
  - **Truncating the stream:** Removing trailing segments fails GCM tag verification because the last valid segment lacks the `isLastSegmentFlag = 1` bit in its nonce.
  - **Swapping blobs across files:** Moving file A's ciphertext to file B's UUID fails authentication because `fileId` in the AAD differs.

---

## 4. Key Derivation & Memory Hygiene Trade-Offs

- **Argon2id Parameters:** Default profile `memoryKiB = 65536` (64 MiB), `iterations = 3`, `parallelism = 1` (~350–700 ms on modern ARM64 mobile CPUs).
  - *Trade-off:* 64 MiB fits comfortably within Android app heap limits (`minSdk 26`, typically ≥ 192–512 MiB `largeHeap` / native heap) without triggering OOM kills during unlock, while still imposing a ~20,000x memory-bandwidth penalty on GPU/ASIC cracking compared to PBKDF2.
  - *Fallback:* If Argon2 initialization fails on a constrained/non-standard environment, `PBKDF2-HMAC-SHA256` with `600,000` iterations (OWASP 2023+ minimum) is supported and explicitly recorded in the `KdfParams` header so existing vaults always derive deterministically with their stored parameters.
- **No `String` Secrets:** Passwords and Recovery Keys are captured and processed exclusively as `CharArray`, converted directly to UTF-8 `ByteArray` via `CharsetEncoder` into a stack-scoped buffer, and zero-filled (`Arrays.fill(..., 0)`) inside `finally` blocks immediately after KDF execution.

---

## 5. Tamper-Resistant Lockout State

- Failed-attempt counters, current backoff deadline (`elapsedRealtime`), and observed `bootCount` are serialized and authenticated with an **HMAC-SHA256 tag** using a dedicated device-bound Keystore HMAC key (`PURPOSE_SIGN | PURPOSE_VERIFY`, no user-auth required so lockout can be checked *before* unlock).
- If the stored lockout file is tampered with or its HMAC verification fails, the vault treats the state as maximum suspicious tampering (escalating backoff / requiring Recovery Key or full lockout cooldown) rather than resetting to `0` attempts.
- Comparing `SystemClock.elapsedRealtime()` against the stored monotonic deadline—and requiring `currentBootCount == storedBootCount`—prevents bypassing delays via system clock rollback or device reboot.
