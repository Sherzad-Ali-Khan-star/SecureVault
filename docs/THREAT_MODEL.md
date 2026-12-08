# SecureVault Threat Model

**Document Version:** 1.0  
**Target Standard:** OWASP MASVS v2.1 (Level 2 — Defense-in-Depth + Resilience)  
**Scope:** Offline-only Android private file locker (`minSdk 26`, Android 8.0+)

---

## 1. Security Philosophy & Core Invariants

SecureVault is an offline-only vault where **security strictly supersedes convenience**:
1. **Zero network surface:** No `INTERNET` permission, no telemetry, no crash uploaders, no cloud sync.
2. **Zero plaintext at rest:** File contents, file names, folder trees, thumbnails, search indexes, and metadata are always encrypted at rest.
3. **No backdoors or silent recovery:** Without the Master Password, an unlocked StrongBox/TEE-bound biometric session, or the user-held Recovery Key, vault contents are mathematically unrecoverable.
4. **Fail-closed defaults:** Locking immediately purges in-memory keys, decrypted caches, thumbnails, and search indexes.

---

## 2. Assets to Protect

| Asset ID | Asset | Confidentiality | Integrity | Availability |
|---|---|---|---|---|
| **A1** | Vault file payloads (photos, videos, PDFs, docs, ZIPs) | Critical | Critical | High |
| **A2** | File metadata (filenames, folder hierarchy, sizes, original timestamps, MIME types, thumbnails) | Critical | Critical | High |
| **A3** | Vault Master Key (VMK) & per-file Data Keys (FDKs) | Critical | Critical | Critical |
| **A4** | Master Password & Recovery Key | Critical | Critical | High |
| **A5** | Lockout counters, timestamps, and boot-count state | Medium | Critical (anti-tamper) | Medium |
| **A6** | In-memory decrypted viewing buffers & search index | Critical | High | Low (ephemeral) |

---

## 3. Trust Boundaries

1. **TB-1 (User ↔ App UI):** Shoulder-surfing, screenshots, screen-casting, keyboard/clipboard snooping, accessibility overlay attacks.
2. **TB-2 (App Process Memory ↔ OS / Forensic Dump):** Plaintext keys, passwords (`CharArray` vs immutable `String`), decrypted media frames, and Room DB handles in RAM.
3. **TB-3 (App Process ↔ Android Keystore / StrongBox / TEE):** Hardware-backed key storage isolated from the Android OS userspace; requires hardware-verified `BIOMETRIC_STRONG` authentication before releasing decryption capability.
4. **TB-4 (App Private Storage ↔ External / Shared Storage / Backup):** SAF import streams, MediaStore sources, `FileProvider` export grants, Android Auto Backup / ADB backup.

---

## 4. Explicit Out-of-Scope Threats

The following threats are **explicitly out of scope** because no userspace Android application can defend against them once breached:
- **Fully compromised OS kernel or malicious firmware/bootloader** capable of live kernel memory inspection (`CAP_SYS_PTRACE` / `/dev/mem` / hypervisor introspection) *while the vault is actively unlocked in RAM*.
- **Hardware side-channel / decapping attacks** against the StrongBox SE or SoC TEE silicon.
- **Physical surveillance of the user** entering the Master Password via external cameras (though UI protections mitigate casual shoulder surfing).
- **Forensic recovery of original unencrypted files** on flash storage *prior* to SecureVault import or after `MediaStore` deletion of original files outside SecureVault's container (flash wear-leveling prevents guaranteed erasure of third-party storage).

---

## 5. Threat Matrix & Mitigations (OWASP MASVS L2)

### T1: Lost or Stolen Unlocked Phone
- **Scenario:** Adversary acquires the phone while unlocked or while SecureVault was recently used.
- **Attack Vectors:** Opening SecureVault from Android Recents, viewing recent-apps thumbnail, reading notifications, keeping app alive in background.
- **Mitigations:**
  - `ProcessLifecycleOwner` + `ACTION_SCREEN_OFF` / `ACTION_USER_PRESENT` broadcast receiver triggers **immediate lock** (configurable delay, default `0s` / immediate) when backgrounded or screen turns off.
  - `FLAG_SECURE` on all Activities and Dialogs blocks screenshots, screen recording, Miracast/Display casting, and OS Recents snapshots.
  - `setRecentsScreenshotEnabled(false)` (API 33+) + branded blank privacy overlay rendered in Recents.
  - Idle inactivity timer auto-locks even if the screen stays on.
  - Locking immediately zeroes VMK, FDKs, SQLCipher passphrase, in-memory thumbnails, decrypted temp files, and search index.
- **MASVS Mapping:** `MASVS-STORAGE-2`, `MASVS-AUTH-2`, `MASVS-PLATFORM-1`.

### T2: Lost or Stolen Locked Phone
- **Scenario:** Adversary has physical possession of a locked device and attempts offline brute-force or biometric bypass.
- **Attack Vectors:** Guessing weak passwords, spoofing Class 2 (2D) face unlock, bypassing UI lockout via clock manipulation or reboot.
- **Mitigations:**
  - Minimum 10-character Master Password enforced at setup with strength meter and common-password blocklist.
  - Key derivation via **Argon2id** (64 MiB memory, 3 iterations, parallelism 1; PBKDF2-HMAC-SHA256 ≥ 600,000 iterations fallback) slows offline GPU/ASIC brute force.
  - Biometric unlock restricted exclusively to `BIOMETRIC_STRONG` (Class 3) bound to a Keystore `CryptoObject`; Class 2 face unlock is rejected.
  - Biometric unlock disabled after device reboot, after configurable timeout (`N` hours), or after 5 failed biometric attempts—requiring the Master Password.
  - Exponential lockout backoff (`30s`, `1m`, `5m`, `15m`, `1h`) tracked using `SystemClock.elapsedRealtime()` + `Settings.Global.BOOT_COUNT`, HMAC-authenticated with a Keystore/device integrity key so changing wall-clock time or rebooting cannot reset lockout.
  - Optional (off by default, explicit warning) auto-wipe after `N` consecutive failures crypto-shreds the wrapped VMK slots and encrypted store.
- **MASVS Mapping:** `MASVS-CRYPTO-1`, `MASVS-CRYPTO-2`, `MASVS-AUTH-1`, `MASVS-AUTH-2`.

### T3: Malicious Apps on the Device
- **Scenario:** Another installed app attempts to read SecureVault files, hijack intents, sniff clipboard, log keystrokes, or overlay the UI.
- **Attack Vectors:** Exported components, `FileProvider` path traversal, clipboard sniffing, IME/autofill credential harvesting, StrandHogg task hijacking, tapjacking.
- **Mitigations:**
  - All Activities, Services, Receivers, and Providers set `android:exported="false"` (except the main launcher Activity; `FileProvider` uses `grantUriPermissions="true"` with short-lived single-URI grants only during explicit export).
  - No deep links or implicit intents into vault content.
  - `taskAffinity=""` and `launchMode="singleTask"` prevent StrandHogg task hijacking.
  - `filterTouchesWhenObscured = true` on sensitive input/auth surfaces mitigates tapjacking overlays.
  - Password Compose fields disable autofill (`autofillHints` omitted / `IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS`), disable spellcheck/suggestions, set `IME_FLAG_NO_PERSONALIZED_LEARNING` (incognito keyboard), and block copy/cut/clipboard actions.
  - Strict ZIP path-canonicalization & decompression-bomb limits prevent malicious archive imports from overwriting app files or exhausting memory.
- **MASVS Mapping:** `MASVS-PLATFORM-1`, `MASVS-PLATFORM-2`, `MASVS-CODE-4`, `MASVS-RESILIENCE-4`.

### T4: Shoulder Surfing
- **Scenario:** Bystander observes password entry or private media on screen.
- **Mitigations:**
  - Password masked by default with explicit hold/toggle reveal option.
  - `FLAG_SECURE` prevents covert screen capture or wireless display mirroring.
  - Quick lock button / instant background lock.
- **MASVS Mapping:** `MASVS-STORAGE-2`, `MASVS-PLATFORM-1`.

### T5: ADB or Backup Extraction
- **Scenario:** Attacker connects device via USB/ADB or extracts Android Auto Backup / Device-to-Device transfer backups.
- **Attack Vectors:** `adb backup`, Android cloud backup, device-to-device migration, `adb shell run-as` on debuggable builds, reading `SharedPreferences` or unencrypted SQLite.
- **Mitigations:**
  - `android:allowBackup="false"`, `android:dataExtractionRules` and `android:fullBackupContent` explicitly exclude all domains (`root`, `file`, `database`, `sharedpref`, `external`).
  - Release builds enforce `isDebuggable = false`, R8 minification/obfuscation, and release log stripping.
  - Zero sensitive data in `SharedPreferences`, saved instance state, or intents.
  - Room database encrypted with SQLCipher using a Key-Hierarchy-derived key; blobs encrypted with Tink `StreamingAead`.
  - In-app SAF backup produces a self-contained, Argon2id-encrypted, whole-archive authenticated container under a separate backup passphrase.
- **MASVS Mapping:** `MASVS-STORAGE-1`, `MASVS-STORAGE-2`, `MASVS-RESILIENCE-2`.

### T6: Rooted Device / Runtime Tampering
- **Scenario:** Device is rooted (Magisk/KernelSU), hooked via Frida/Xposed, or APK is repackaged/debugged.
- **Attack Vectors:** Dumping process memory while unlocked, hooking `BiometricPrompt` callbacks, bypassing UI lock screens, tampering with APK.
- **Mitigations:**
  - **Cryptographic enforcement over UI checks:** Biometric authentication uses `BiometricPrompt` with `CryptoObject` wrapping a Keystore cipher; hooking `onAuthenticationSucceeded` without hardware biometric verification cannot unlock the `Cipher` or unwrap the VMK.
  - **Detection & User Warning:** Startup checks verify APK signing certificate digest, `Debug.isDebuggerConnected()`, `ro.debuggable`, `su` binaries, Magisk/Frida indicators, and Play Integrity API (when Play Services is present). Users receive a clear risk warning with the option to proceed or lock/exit—detection is defense-in-depth, never the sole protection.
  - StrongBox hardware-backed Keystore isolates long-term wrapping keys from root userspace where hardware is present.
- **MASVS Mapping:** `MASVS-RESILIENCE-1`, `MASVS-RESILIENCE-2`, `MASVS-RESILIENCE-3`, `MASVS-AUTH-1`.

### T7: Forensic Imaging of Storage
- **Scenario:** Raw NAND flash / UFS image is extracted via JTAG, chip-off, or recovery mode (`TWRP`) and analyzed offline.
- **Attack Vectors:** Recovering unencrypted temp files, plaintext thumbnails, Room DB metadata, filenames, original timestamps, or deleted file remnants.
- **Mitigations:**
  - **No plaintext temp files:** Import streams directly from SAF `ContentResolver` `InputStream` into Tink `StreamingAead` output; video playback streams directly through a custom Media3 `DataSource` backed by `SeekableByteChannel` decryption; PDF/image viewers decode from in-memory buffers (or encrypted-then-wiped no-backup private cache when an OS renderer strictly requires an FD, wiped on close/lock).
  - **Opaque storage layout:** Encrypted blobs stored under random UUID filenames with no extension, no plaintext thumbnails (thumbnails are encrypted with `PURPOSE_THUMBNAIL` AAD), and zeroed/synthetic file mtimes.
  - **Metadata confidentiality:** Filenames, folder paths, MIME types, sizes, and notes reside solely inside the SQLCipher-encrypted Room database.
  - **Crypto-shredding on permanent delete:** Destroying the file's wrapped Data Key (`FDK`) renders the ciphertext permanently unrecoverable even if flash wear-leveling retains old blocks; blob is additionally overwritten before unlinking.
- **MASVS Mapping:** `MASVS-STORAGE-1`, `MASVS-STORAGE-2`, `MASVS-CRYPTO-1`.

### T8: User Forgets Master Password
- **Scenario:** User permanently forgets their Master Password.
- **Attack Vectors / Failure Modes:** Permanent data loss vs. insecure backdoor recovery questions.
- **Mitigations:**
  - Traditional security questions (low-entropy, guessable) are eliminated.
  - During setup, a 160-bit (32-character Crockford Base32) **Recovery Key** is generated from CSPRNG, displayed once, and verified via re-entry confirmation.
  - Recovery Key wraps an independent copy of the VMK via Argon2id.
  - If the user forgets the Master Password, entering the Recovery Key unwraps the VMK and allows re-wrapping it under a new Master Password without re-encrypting vault files.
  - If both the Master Password and Recovery Key are lost, data is intentionally and permanently unrecoverable.
- **MASVS Mapping:** `MASVS-CRYPTO-1`, `MASVS-AUTH-1`.

---

## 6. OWASP MASVS L2 Alignment Summary

| MASVS Category | Requirement | SecureVault Architectural Control |
|---|---|---|
| **MASVS-STORAGE** | No sensitive data in clear, logs, backups, keyboard cache, or temp files | Tink `StreamingAead` blobs, SQLCipher DB, `allowBackup=false`, incognito IME, memory-only decryption & search index |
| **MASVS-CRYPTO** | Strong modern algorithms, proper key management & random IVs | AES-256-GCM, Argon2id (64 MiB), HKDF-SHA256, 256-bit VMK + per-file FDKs, StrongBox/TEE Keystore, no nonce reuse |
| **MASVS-AUTH** | Hardware-backed biometric auth, lockout protection | `BIOMETRIC_STRONG` + `CryptoObject`, `setInvalidatedByBiometricEnrollment(true)`, tamper-resistant `elapsedRealtime` + boot-count backoff |
| **MASVS-NETWORK** | Minimal/secure network footprint | Zero `INTERNET` permission, strict cleartext-denying `network_security_config.xml`, zero network SDKs |
| **MASVS-PLATFORM** | IPC hardening, UI privacy | `exported=false`, no deep links, `FLAG_SECURE`, `FLAG_IMMUTABLE`, `taskAffinity=""`, tapjacking filter |
| **MASVS-CODE** | Input validation, memory safety, release hardening | ZIP-slip & bomb guards, `CharArray` zeroization, R8 obfuscation, Detekt & Android Lint |
| **MASVS-RESILIENCE** | Anti-tamper & root/debugger awareness | Signature check, root/Frida/debug detection warning, Play Integrity support, crypto-enforced auth |
