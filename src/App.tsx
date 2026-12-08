/**
 * @license
 * SPDX-License-Identifier: Apache-2.0
 */

import { Download, FileCheck2, KeyRound, Lock, ShieldCheck, Smartphone, Terminal } from 'lucide-react';

export default function App() {
  return (
    <div className="min-h-screen bg-slate-950 text-slate-100 antialiased">
      <div className="mx-auto max-w-4xl px-5 py-10 sm:py-14">
        <header className="mb-10 flex flex-col gap-4 border-b border-slate-800 pb-8">
          <div className="inline-flex w-fit items-center gap-2 rounded-lg border border-emerald-500/30 bg-emerald-500/10 px-3 py-1.5 text-xs font-semibold tracking-wide text-emerald-300 uppercase">
            <ShieldCheck className="h-4 w-4" />
            OWASP MASVS L2 • Android 8.0+ (minSdk 26)
          </div>
          <h1 className="text-3xl font-bold tracking-tight text-white sm:text-4xl">
            SecureVault for Android
          </h1>
          <p className="max-w-2xl text-sm leading-relaxed text-slate-300 sm:text-base">
            Offline-only private file locker built in Kotlin, Jetpack Compose, Google Tink Streaming AEAD,
            SQLCipher, Argon2id, and StrongBox/TEE Android Keystore. Zero network permissions, zero telemetry,
            and no backdoors.
          </p>
        </header>

        <section className="mb-8 rounded-2xl border border-amber-500/30 bg-amber-500/10 p-5">
          <div className="flex items-start gap-3">
            <Smartphone className="mt-0.5 h-5 w-5 shrink-0 text-amber-300" />
            <div className="space-y-2 text-sm text-amber-100">
              <h2 className="font-semibold text-amber-200">
                How to Get the Installable &amp; Shareable Android APK
              </h2>
              <p className="text-amber-100/90">
                This web preview hosts project documentation only—SecureVault runs natively on Android so it can
                enforce <code className="rounded bg-slate-900/70 px-1.5 py-0.5 text-xs">FLAG_SECURE</code>,{' '}
                <code className="rounded bg-slate-900/70 px-1.5 py-0.5 text-xs">BIOMETRIC_STRONG</code>{' '}
                CryptoObject hardware keys, SQLCipher, and offline isolation.
              </p>
            </div>
          </div>
        </section>

        <div className="mb-10 grid gap-5 md:grid-cols-2">
          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
            <div className="mb-3 flex items-center gap-2.5 text-emerald-300">
              <Download className="h-5 w-5" />
              <h3 className="text-base font-semibold text-white">
                1. Publish a Shareable Download Link (GitHub Releases)
              </h3>
            </div>
            <ol className="space-y-2.5 text-sm text-slate-300">
              <li>1. Export this project and push it to a GitHub repository.</li>
              <li>2. Generate a release keystore with <code className="text-emerald-300">keytool</code> and add the 4 signing secrets in GitHub Settings.</li>
              <li>3. Run <strong>Actions → Build &amp; Publish Shareable Signed APK</strong> (or push tag <code className="text-emerald-300">v1.0.0</code>).</li>
              <li>4. Share the GitHub Release link—anyone can download <code className="text-emerald-300">SecureVault-release.apk</code> directly on their Android phone.</li>
            </ol>
          </div>

          <div className="rounded-2xl border border-slate-800 bg-slate-900/70 p-6">
            <div className="mb-3 flex items-center gap-2.5 text-emerald-300">
              <Terminal className="h-5 w-5" />
              <h3 className="text-base font-semibold text-white">
                2. Build &amp; Install Locally (Android Studio / ADB)
              </h3>
            </div>
            <ol className="space-y-2.5 text-sm text-slate-300">
              <li>1. Open the exported folder in <strong>Android Studio</strong> (JDK 17, Android SDK 35).</li>
              <li>2. Run tests across <code className="text-emerald-300">:core-crypto</code>, <code className="text-emerald-300">:domain</code>, and <code className="text-emerald-300">:data</code>.</li>
              <li>3. Use <strong>Build → Generate Signed APK</strong> (<code className="text-emerald-300">release</code> variant with R8 enabled).</li>
              <li>4. Install directly onto your phone via USB (<code className="text-emerald-300">adb install</code>) or file transfer.</li>
            </ol>
          </div>
        </div>

        <section className="grid gap-4 sm:grid-cols-3">
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
            <KeyRound className="mb-2 h-5 w-5 text-emerald-400" />
            <h4 className="text-sm font-semibold text-white">Envelope Key Hierarchy</h4>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              Argon2id (64 MiB) + 256-bit VMK + per-file 256-bit Tink Streaming AEAD keys (1 MB chunks) + 32-char CRC-checked Recovery Key.
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
            <Lock className="mb-2 h-5 w-5 text-emerald-400" />
            <h4 className="text-sm font-semibold text-white">Hardware-Backed Lockout</h4>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              StrongBox/TEE Keystore, Class 3 Biometric CryptoObject, monotonic elapsedRealtime + boot-count HMAC backoff, and auto-lock.
            </p>
          </div>
          <div className="rounded-xl border border-slate-800 bg-slate-900/50 p-4">
            <FileCheck2 className="mb-2 h-5 w-5 text-emerald-400" />
            <h4 className="text-sm font-semibold text-white">Zero-Plaintext Architecture</h4>
            <p className="mt-1 text-xs leading-relaxed text-slate-400">
              SQLCipher Room DB, in-memory search &amp; CameraX PDF scan, Media3 SeekableByteChannel playback, and authenticated offline SAF backups.
            </p>
          </div>
        </section>
      </div>
    </div>
  );
}
