package com.securevault.core.crypto

import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

/**
 * Tamper-resistant persistent authentication lockout state.
 *
 * Delays rely on monotonic [SystemClock.elapsedRealtime] paired with [bootCount], authenticated
 * by a device-bound Keystore HMAC-SHA256 tag so modifying system wall-clock time or rebooting
 * cannot reset or bypass active lockouts.
 */
data class LockoutState(
    val failedPasswordAttempts: Int = 0,
    val failedBiometricAttempts: Int = 0,
    val lockedUntilElapsedMs: Long = 0L,
    val lastObservedElapsedMs: Long = 0L,
    val remainingPenaltyMs: Long = 0L,
    val lastBootCount: Int = 0,
    val lastPasswordUnlockEpochMs: Long = 0L,
    val autoWipeThreshold: Int = 0, // 0 = disabled (off by default)
    val tamperedDetected: Boolean = false
) {
    val isBiometricLockedOut: Boolean
        get() = failedBiometricAttempts >= MAX_BIOMETRIC_ATTEMPTS

    fun remainingLockoutMs(nowElapsedMs: Long, currentBootCount: Int): Long {
        if (currentBootCount != lastBootCount || nowElapsedMs < lastObservedElapsedMs) {
            return remainingPenaltyMs.coerceAtLeast(0L)
        }
        return (lockedUntilElapsedMs - nowElapsedMs).coerceAtLeast(0L)
    }

    fun shouldWipeVault(): Boolean =
        autoWipeThreshold in MIN_AUTO_WIPE_THRESHOLD..MAX_AUTO_WIPE_THRESHOLD &&
            failedPasswordAttempts >= autoWipeThreshold

    companion object {
        const val MAX_BIOMETRIC_ATTEMPTS = 5
        const val MIN_AUTO_WIPE_THRESHOLD = 5
        const val MAX_AUTO_WIPE_THRESHOLD = 30
    }
}

object LockoutPolicy {

    private val BACKOFF_SCHEDULE_MS = longArrayOf(
        0L,           // 0 failures
        0L,           // 1 failure
        0L,           // 2 failures
        30_000L,      // 3 failures -> 30s
        60_000L,      // 4 failures -> 1m
        300_000L,     // 5 failures -> 5m
        900_000L,     // 6 failures -> 15m
        3_600_000L    // 7+ failures -> 1h
    )

    fun backoffDurationForAttempts(failedAttempts: Int): Long {
        if (failedAttempts <= 0) return 0L
        val idx = failedAttempts.coerceAtMost(BACKOFF_SCHEDULE_MS.lastIndex)
        return BACKOFF_SCHEDULE_MS[idx]
    }

    /**
     * Re-anchors an active lockout if the device was rebooted or monotonic clock anomalously regressed.
     */
    fun normalizeForClockAndBoot(
        state: LockoutState,
        nowElapsedMs: Long,
        currentBootCount: Int
    ): LockoutState {
        if (state.lastBootCount == 0) {
            return state.copy(
                lastBootCount = currentBootCount,
                lastObservedElapsedMs = nowElapsedMs
            )
        }

        val rebooted = currentBootCount != state.lastBootCount
        val clockRegressed = nowElapsedMs < state.lastObservedElapsedMs

        return if (rebooted || clockRegressed) {
            val penaltyToPreserve = maxOf(
                state.remainingPenaltyMs,
                if (state.lockedUntilElapsedMs > state.lastObservedElapsedMs) {
                    state.lockedUntilElapsedMs - state.lastObservedElapsedMs
                } else {
                    0L
                }
            )
            state.copy(
                lockedUntilElapsedMs = if (penaltyToPreserve > 0L) nowElapsedMs + penaltyToPreserve else 0L,
                lastObservedElapsedMs = nowElapsedMs,
                remainingPenaltyMs = penaltyToPreserve,
                lastBootCount = currentBootCount
            )
        } else {
            val remaining = (state.lockedUntilElapsedMs - nowElapsedMs).coerceAtLeast(0L)
            state.copy(
                lastObservedElapsedMs = nowElapsedMs,
                remainingPenaltyMs = remaining
            )
        }
    }

    fun recordPasswordFailure(
        currentState: LockoutState,
        nowElapsedMs: Long,
        currentBootCount: Int
    ): LockoutState {
        val normalized = normalizeForClockAndBoot(currentState, nowElapsedMs, currentBootCount)
        val nextAttempts = normalized.failedPasswordAttempts + 1
        val penaltyMs = backoffDurationForAttempts(nextAttempts)
        return normalized.copy(
            failedPasswordAttempts = nextAttempts,
            lockedUntilElapsedMs = if (penaltyMs > 0L) nowElapsedMs + penaltyMs else 0L,
            remainingPenaltyMs = penaltyMs,
            lastObservedElapsedMs = nowElapsedMs,
            lastBootCount = currentBootCount
        )
    }

    fun recordPasswordSuccess(
        currentState: LockoutState,
        nowElapsedMs: Long,
        nowEpochMs: Long,
        currentBootCount: Int
    ): LockoutState {
        return currentState.copy(
            failedPasswordAttempts = 0,
            failedBiometricAttempts = 0,
            lockedUntilElapsedMs = 0L,
            remainingPenaltyMs = 0L,
            lastObservedElapsedMs = nowElapsedMs,
            lastBootCount = currentBootCount,
            lastPasswordUnlockEpochMs = nowEpochMs,
            tamperedDetected = false
        )
    }

    fun recordBiometricFailure(
        currentState: LockoutState,
        nowElapsedMs: Long,
        currentBootCount: Int
    ): LockoutState {
        val normalized = normalizeForClockAndBoot(currentState, nowElapsedMs, currentBootCount)
        return normalized.copy(
            failedBiometricAttempts = normalized.failedBiometricAttempts + 1,
            lastObservedElapsedMs = nowElapsedMs,
            lastBootCount = currentBootCount
        )
    }

    /**
     * Enforces mandatory password unlock after reboot, after [maxBiometricIntervalHours] hours,
     * or after [LockoutState.MAX_BIOMETRIC_ATTEMPTS] failed biometric attempts.
     */
    fun isBiometricUnlockPermitted(
        state: LockoutState,
        nowElapsedMs: Long,
        nowEpochMs: Long,
        currentBootCount: Int,
        maxBiometricIntervalHours: Int
    ): Boolean {
        if (state.tamperedDetected) return false
        if (state.isBiometricLockedOut) return false
        if (state.remainingLockoutMs(nowElapsedMs, currentBootCount) > 0L) return false
        if (state.lastBootCount != 0 && currentBootCount != state.lastBootCount) return false
        if (state.lastPasswordUnlockEpochMs <= 0L) return false

        val maxAgeMs = maxBiometricIntervalHours.toLong().coerceAtLeast(1L) * 3_600_000L
        val elapsedSincePassword = nowEpochMs - state.lastPasswordUnlockEpochMs
        return elapsedSincePassword in 0L..maxAgeMs
    }
}

/**
 * Serializes and HMAC-SHA256 authenticates [LockoutState] for tamper-resistant local persistence.
 * If verification fails, fails closed by returning a max-lockout tampered state.
 */
class LockoutStateCodec(
    private val macProvider: MacProvider
) {
    fun encode(state: LockoutState): ByteArray {
        val payload = serializePayload(state)
        val tag = macProvider.computeHmacSha256(payload)
        val out = ByteArray(payload.size + tag.size)
        System.arraycopy(payload, 0, out, 0, payload.size)
        System.arraycopy(tag, 0, out, payload.size, tag.size)
        return out
    }

    fun decodeAndVerify(encoded: ByteArray, nowElapsedMs: Long, currentBootCount: Int): LockoutState {
        if (encoded.size <= HMAC_SIZE_BYTES + 8) {
            return tamperedFallback(nowElapsedMs, currentBootCount)
        }
        val payloadLen = encoded.size - HMAC_SIZE_BYTES
        val payload = encoded.copyOfRange(0, payloadLen)
        val tag = encoded.copyOfRange(payloadLen, encoded.size)

        if (!macProvider.verifyHmacSha256(payload, tag)) {
            return tamperedFallback(nowElapsedMs, currentBootCount)
        }

        return try {
            val input = DataInputStream(ByteArrayInputStream(payload))
            val version = input.readByte()
            if (version != WIRE_VERSION) {
                return tamperedFallback(nowElapsedMs, currentBootCount)
            }
            val failedPwd = input.readInt()
            val failedBio = input.readInt()
            val lockedUntil = input.readLong()
            val lastElapsed = input.readLong()
            val remaining = input.readLong()
            val bootCount = input.readInt()
            val lastPwdUnlock = input.readLong()
            val wipeThreshold = input.readInt()
            val tampered = input.readBoolean()

            LockoutState(
                failedPasswordAttempts = failedPwd.coerceAtLeast(0),
                failedBiometricAttempts = failedBio.coerceAtLeast(0),
                lockedUntilElapsedMs = lockedUntil.coerceAtLeast(0L),
                lastObservedElapsedMs = lastElapsed.coerceAtLeast(0L),
                remainingPenaltyMs = remaining.coerceAtLeast(0L),
                lastBootCount = bootCount.coerceAtLeast(0),
                lastPasswordUnlockEpochMs = lastPwdUnlock.coerceAtLeast(0L),
                autoWipeThreshold = wipeThreshold.coerceAtLeast(0),
                tamperedDetected = tampered
            )
        } catch (_: Exception) {
            tamperedFallback(nowElapsedMs, currentBootCount)
        }
    }

    private fun serializePayload(state: LockoutState): ByteArray {
        val baos = ByteArrayOutputStream(64)
        DataOutputStream(baos).use { out ->
            out.writeByte(WIRE_VERSION.toInt())
            out.writeInt(state.failedPasswordAttempts)
            out.writeInt(state.failedBiometricAttempts)
            out.writeLong(state.lockedUntilElapsedMs)
            out.writeLong(state.lastObservedElapsedMs)
            out.writeLong(state.remainingPenaltyMs)
            out.writeInt(state.lastBootCount)
            out.writeLong(state.lastPasswordUnlockEpochMs)
            out.writeInt(state.autoWipeThreshold)
            out.writeBoolean(state.tamperedDetected)
        }
        return baos.toByteArray()
    }

    private fun tamperedFallback(nowElapsedMs: Long, currentBootCount: Int): LockoutState {
        val maxPenalty = LockoutPolicy.backoffDurationForAttempts(7)
        return LockoutState(
            failedPasswordAttempts = 7,
            failedBiometricAttempts = LockoutState.MAX_BIOMETRIC_ATTEMPTS,
            lockedUntilElapsedMs = nowElapsedMs + maxPenalty,
            lastObservedElapsedMs = nowElapsedMs,
            remainingPenaltyMs = maxPenalty,
            lastBootCount = currentBootCount,
            tamperedDetected = true
        )
    }

    companion object {
        private const val WIRE_VERSION: Byte = 1
        private const val HMAC_SIZE_BYTES = 32
    }
}
