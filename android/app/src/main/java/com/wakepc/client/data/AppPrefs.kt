package com.wakepc.client.data

import android.content.Context
import androidx.core.content.edit
import com.wakepc.client.security.SecretBox
import com.wakepc.client.totp.TotpParams
import org.json.JSONArray
import org.json.JSONObject

data class Header(val name: String, val value: String)

/** Non-secret metadata about the paired key (the secret is in the Keystore). */
data class PairedKey(val kid: String, val params: TotpParams, val targetName: String)

/** A wake in progress, so the app can resume watching after a restart. */
data class ActiveWake(val ticket: String, val wsPath: String, val statusPath: String, val deadline: Long)

class AppPrefs(context: Context) {
    private val sp = context.getSharedPreferences("wakepc", Context.MODE_PRIVATE)

    var baseUrl: String
        get() = sp.getString("base_url", "").orEmpty()
        set(v) = sp.edit { putString("base_url", v.trim().trimEnd('/')) }

    var headers: List<Header>
        get() {
            val blob = sp.getString("headers_enc", null) ?: return emptyList()
            return try {
                val arr = JSONArray(SecretBox.decrypt(blob))
                List(arr.length()) { i ->
                    val o = arr.getJSONObject(i)
                    Header(o.getString("n"), o.getString("v"))
                }
            } catch (e: Exception) {
                emptyList() // key lost (e.g. app data restored) → start clean
            }
        }
        set(list) {
            val arr = JSONArray()
            list.filter { it.name.isNotBlank() }.forEach {
                arr.put(JSONObject().put("n", it.name.trim()).put("v", it.value.trim()))
            }
            sp.edit { putString("headers_enc", SecretBox.encrypt(arr.toString())) }
        }

    var pairedKey: PairedKey?
        get() {
            val kid = sp.getString("kid", null) ?: return null
            return PairedKey(
                kid = kid,
                params = TotpParams(
                    alg = sp.getString("alg", "SHA256")!!,
                    len = sp.getInt("len", 10),
                    period = sp.getInt("period", 30),
                    enc = sp.getString("enc", "C32")!!,
                ),
                targetName = sp.getString("target_name", "PC")!!,
            )
        }
        set(k) = sp.edit {
            if (k == null) {
                listOf("kid", "alg", "len", "period", "enc", "target_name").forEach { remove(it) }
            } else {
                putString("kid", k.kid)
                putString("alg", k.params.alg)
                putInt("len", k.params.len)
                putInt("period", k.params.period)
                putString("enc", k.params.enc)
                putString("target_name", k.targetName)
            }
        }

    /** Client-side rate limit: the power button stays locked until this time. */
    var cooldownUntil: Long
        get() = sp.getLong("cooldown_until", 0L)
        set(v) = sp.edit { putLong("cooldown_until", v) }

    /**
     * Server clock minus phone clock (ms), measured from API responses. Added
     * to the phone clock when computing codes, so a phone with a wrong clock
     * still produces codes the server accepts.
     */
    var clockOffsetMs: Long
        get() = sp.getLong("clock_offset_ms", 0L)
        set(v) = sp.edit { putLong("clock_offset_ms", v) }

    var cameraDenials: Int
        get() = sp.getInt("camera_denials", 0)
        set(v) = sp.edit { putInt("camera_denials", v) }

    var activeWake: ActiveWake?
        get() {
            val t = sp.getString("active_ticket", null) ?: return null
            return ActiveWake(
                t,
                sp.getString("active_ws", "/api/v1/wake/ws")!!,
                sp.getString("active_status", "/api/v1/wake/status")!!,
                sp.getLong("active_deadline", 0L),
            )
        }
        set(a) = sp.edit(commit = true) {
            if (a == null) {
                remove("active_ticket"); remove("active_ws"); remove("active_status"); remove("active_deadline")
            } else {
                putString("active_ticket", a.ticket)
                putString("active_ws", a.wsPath)
                putString("active_status", a.statusPath)
                putLong("active_deadline", a.deadline)
            }
        }
}
