# SecureVault (Android)

Offline-only private file locker for Android (`minSdk 26`, `targetSdk 35`) aligned with **OWASP MASVS L2**.

## Making a Shareable, Directly Downloadable `.apk` for Android Phones

Because this repository must be compiled with the Android SDK + JDK 17, you can produce a directly downloadable, shareable `.apk` in either of two ways:

### Option 1: GitHub Releases (Shareable Direct-Download Link)
1. Push this project to a GitHub repository.
2. Generate your private release signing keystore once on any machine with Java:
   ```bash
   keytool -genkeypair -v -keystore securevault-release.jks -keyalg RSA -keysize 4096 -validity 10000 -alias securevault
   base64 -w 0 securevault-release.jks
   ```
3. In your GitHub repo (**Settings > Secrets and variables > Actions**), add:
   - `SIGNING_KEYSTORE_BASE64`
   - `SIGNING_KEYSTORE_PASSWORD`
   - `SIGNING_KEY_ALIAS` (`securevault`)
   - `SIGNING_KEY_PASSWORD`
4. Run **Actions > Build & Publish Shareable Signed APK** (or push a tag like `git tag v1.0.0 && git push --tags`).
5. Share the resulting **GitHub Release** URL—anyone can download `SecureVault-release.apk` directly onto their Android phone and verify it against `SecureVault-release.apk.sha256`.

### Option 2: Build Locally in Android Studio
1. Open this folder in **Android Studio** (JDK 17, Android SDK 35).
2. Run **Build > Generate Signed App Bundle / APK > APK** (`release` variant).
3. Transfer `app/release/SecureVault-v1.0.0-release.apk` to your phone (or install via `adb install`).

## Security Verification Docs
- `/docs/THREAT_MODEL.md`
- `/docs/CRYPTO_DESIGN.md`
- `/docs/SECURITY_REVIEW_MASVS.md`
