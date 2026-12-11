package com.wakepc.client.security

import android.security.keystore.KeyPermanentlyInvalidatedException
import androidx.biometric.BiometricManager
import androidx.biometric.BiometricManager.Authenticators.BIOMETRIC_STRONG
import androidx.biometric.BiometricManager.Authenticators.DEVICE_CREDENTIAL
import androidx.biometric.BiometricPrompt
import androidx.core.content.ContextCompat
import androidx.fragment.app.FragmentActivity
import com.wakepc.client.totp.Totp
import com.wakepc.client.totp.TotpParams
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

const val AUTHENTICATORS = BIOMETRIC_STRONG or DEVICE_CREDENTIAL

/** Thrown when the user cancels or the prompt fails. */
class AuthCancelledException(val code: Int, message: String) : Exception(message)

/** Thrown when the Keystore key is gone/invalidated → user must re-pair. */
class KeyInvalidatedException(message: String) : Exception(message)

fun canAuthenticate(activity: FragmentActivity): String? =
    when (BiometricManager.from(activity).canAuthenticate(AUTHENTICATORS)) {
        BiometricManager.BIOMETRIC_SUCCESS -> null
        BiometricManager.BIOMETRIC_ERROR_NONE_ENROLLED ->
            "Điện thoại chưa đặt vân tay hoặc mã PIN/mật khẩu khoá màn hình"
        BiometricManager.BIOMETRIC_ERROR_NO_HARDWARE,
        BiometricManager.BIOMETRIC_ERROR_HW_UNAVAILABLE ->
            "Không dùng được cảm biến sinh trắc học / khoá màn hình"
        BiometricManager.BIOMETRIC_ERROR_SECURITY_UPDATE_REQUIRED ->
            "Cần cập nhật bảo mật hệ thống để xác thực"
        else -> "Không xác thực được trên thiết bị này"
    }

private suspend fun FragmentActivity.prompt(
    title: String,
    subtitle: String,
    crypto: BiometricPrompt.CryptoObject,
): BiometricPrompt.AuthenticationResult = suspendCancellableCoroutine { cont ->
    val prompt = BiometricPrompt(this, ContextCompat.getMainExecutor(this),
        object : BiometricPrompt.AuthenticationCallback() {
            override fun onAuthenticationSucceeded(result: BiometricPrompt.AuthenticationResult) {
                if (cont.isActive) cont.resume(result)
            }

            override fun onAuthenticationError(errorCode: Int, errString: CharSequence) {
                if (cont.isActive) cont.resumeWithException(AuthCancelledException(errorCode, errString.toString()))
            }
            // onAuthenticationFailed = one bad finger; the prompt stays open.
        })
    val info = BiometricPrompt.PromptInfo.Builder()
        .setTitle(title)
        .setSubtitle(subtitle)
        .setAllowedAuthenticators(AUTHENTICATORS) // fingerprint, or PIN/pattern/password
        .setConfirmationRequired(false)
        .build()
    prompt.authenticate(info, crypto)
    cont.invokeOnCancellation { prompt.cancelAuthentication() }
}

/**
 * Shows the fingerprint / PIN prompt and, once unlocked, computes the current
 * TOTP code with the Keystore key. [clockOffsetMs] (server − phone clock)
 * corrects a phone whose clock is off; the step is computed after the prompt
 * so time spent authenticating does not matter.
 */
suspend fun FragmentActivity.authorizeCode(
    params: TotpParams,
    title: String,
    subtitle: String,
    clockOffsetMs: Long = 0L,
): String {
    canAuthenticate(this)?.let { throw AuthCancelledException(-1, it) }
    val mac = try {
        TotpKeyStore.newMac(params)
    } catch (e: KeyPermanentlyInvalidatedException) {
        throw KeyInvalidatedException("Token trong máy đã bị vô hiệu (đổi khoá màn hình?) — hãy ghép cặp lại")
    } catch (e: IllegalStateException) {
        throw KeyInvalidatedException(e.message ?: "Chưa có token")
    }
    val result = prompt(title, subtitle, BiometricPrompt.CryptoObject(mac))
    val unlocked = result.cryptoObject?.mac ?: throw AuthCancelledException(-2, "Xác thực không trả về khoá")
    val step = Totp.step(System.currentTimeMillis() + clockOffsetMs, params.period)
    return Totp.encode(unlocked.doFinal(Totp.message(step)), params)
}
