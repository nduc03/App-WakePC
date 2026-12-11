package com.wakepc.client.security

import android.security.keystore.KeyProperties
import android.security.keystore.KeyProtection
import com.wakepc.client.totp.TotpParams
import java.security.KeyStore
import javax.crypto.Mac
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * The TOTP secret is imported into the Android Keystore as an HMAC key that
 * can only be used right after a biometric / screen-lock authentication
 * (auth-per-use, bound through BiometricPrompt.CryptoObject). The raw secret
 * never sits in app storage and cannot be extracted.
 */
object TotpKeyStore {
    private const val PROVIDER = "AndroidKeyStore"
    private const val ALIAS = "wakepc_totp_v1"

    private fun keyStore(): KeyStore = KeyStore.getInstance(PROVIDER).apply { load(null) }

    fun hasKey(): Boolean = keyStore().containsAlias(ALIAS)

    fun delete() {
        val ks = keyStore()
        if (ks.containsAlias(ALIAS)) ks.deleteEntry(ALIAS)
    }

    /**
     * Imports [secret] (and wipes the array). Requires a secure lock screen,
     * otherwise the Keystore refuses auth-bound keys.
     */
    fun import(secret: ByteArray, params: TotpParams) {
        try {
            val protection = KeyProtection.Builder(KeyProperties.PURPOSE_SIGN)
                .setUserAuthenticationRequired(true)
                .setUserAuthenticationParameters(
                    0, // every use needs a fresh authentication
                    KeyProperties.AUTH_BIOMETRIC_STRONG or KeyProperties.AUTH_DEVICE_CREDENTIAL,
                )
                // Enrolling a new fingerprint should not force a re-pair; the
                // PIN fallback already gates the key. (See QUESTIONS.md.)
                .setInvalidatedByBiometricEnrollment(false)
                .build()
            val key = SecretKeySpec(secret, params.macAlgorithm)
            keyStore().setEntry(ALIAS, KeyStore.SecretKeyEntry(key), protection)
        } finally {
            secret.fill(0)
        }
    }

    /** A Mac initialised with the Keystore key, to be unlocked by BiometricPrompt. */
    fun newMac(params: TotpParams): Mac {
        val key = keyStore().getKey(ALIAS, null) as? SecretKey
            ?: throw IllegalStateException("Chưa có token — hãy ghép cặp lại")
        return Mac.getInstance(params.macAlgorithm).apply { init(key) }
    }
}
