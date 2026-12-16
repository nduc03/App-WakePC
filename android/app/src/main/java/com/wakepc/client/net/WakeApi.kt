package com.wakepc.client.net

import com.wakepc.client.data.Header
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.channels.awaitClose
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.callbackFlow
import kotlinx.coroutines.flow.channelFlow
import kotlinx.coroutines.isActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withContext
import okhttp3.Call
import okhttp3.Callback
import okhttp3.HttpUrl.Companion.toHttpUrl
import okhttp3.MediaType.Companion.toMediaType
import okhttp3.OkHttpClient
import okhttp3.Request
import okhttp3.RequestBody.Companion.toRequestBody
import okhttp3.Response
import okhttp3.WebSocket
import okhttp3.WebSocketListener
import org.json.JSONObject
import java.io.IOException
import java.util.concurrent.TimeUnit
import kotlin.coroutines.resume
import kotlin.coroutines.resumeWithException

/** Server-side error mapped from `{"ok":false,"error":..., "message":...}`. */
class ApiException(
    val http: Int,
    val code: String,
    message: String,
    val retryAfterSec: Int? = null,
    val ticket: String? = null,
    val timeoutSec: Int? = null,
) : Exception(message)

data class WakeStarted(
    val wakeId: String,
    val ticket: String,
    val wsPath: String,
    val statusPath: String,
    val timeoutSec: Int,
    val cooldownSec: Int,
    val target: String,
)

/** [clockOffsetMs] = server − phone clock, null when the round trip was too slow to trust. */
data class ServerClock(val serverTime: Long, val clockOffsetMs: Long?)

data class CheckResult(val offsetSteps: Int, val serverTime: Long, val target: String, val clockOffsetMs: Long?)

/** GET /api/v1/status — probes the target once to report whether it is already on. */
data class TargetStatusResponse(
    val online: Boolean,
    val via: String,
    val target: String,
    val wakeActive: Boolean,
    val serverTime: Long,
    val clockOffsetMs: Long?,
)

/** GET /api/v1/ratelimit — needs no code and is not counted as an attempt. */
data class RateLimit(
    val serverTime: Long,
    val cooldownLimitSec: Int,
    val cooldownRetryAfterSec: Int,
    val lastWakeAt: Long?,
    val failures: Int,
    val maxFailures: Int,
    val blocked: Boolean,
    val blockedRetryAfterSec: Int,
    val wakeActive: Boolean,
    val clockOffsetMs: Long?,
)

data class WakeStatus(
    val state: String, // waking | online | timeout | error
    val attempts: Int,
    val elapsedMs: Long,
    val timeoutMs: Long,
    val message: String,
    val target: String,
    /** Probe method that saw the machine, e.g. "icmp" or "tcp:445" (online only). */
    val via: String = "",
) {
    val terminal get() = state != "waking"

    companion object {
        fun parse(json: String): WakeStatus = JSONObject(json).let {
            WakeStatus(
                state = it.optString("state", "error"),
                attempts = it.optInt("attempts"),
                elapsedMs = it.optLong("elapsed_ms"),
                timeoutMs = it.optLong("timeout_ms"),
                message = it.optString("message"),
                target = it.optString("target"),
                via = it.optString("via"),
            )
        }
    }
}

/**
 * REST + WebSocket client. Every request (including the WS upgrade) carries
 * the user's custom headers, e.g. Cloudflare Access service-token headers.
 */
class WakeApi(baseUrl: String, private val headers: List<Header>) {
    private val base = baseUrl.trim().trimEnd('/')

    init {
        require(base.startsWith("http://") || base.startsWith("https://")) {
            "Base URL phải bắt đầu bằng http:// hoặc https://"
        }
        base.toHttpUrl() // validates
    }

    companion object {
        private val JSON = "application/json; charset=utf-8".toMediaType()
        val client: OkHttpClient = OkHttpClient.Builder()
            .connectTimeout(10, TimeUnit.SECONDS)
            .readTimeout(20, TimeUnit.SECONDS)
            .writeTimeout(10, TimeUnit.SECONDS)
            // WS keep-alive; Cloudflare closes idle sockets after ~100 s.
            .pingInterval(20, TimeUnit.SECONDS)
            .build()
    }

    private fun url(path: String) = base + path

    private fun request(path: String) = Request.Builder().url(url(path)).apply {
        headers.forEach { addHeader(it.name, it.value) }
        header("User-Agent", "WakePC-Android/1")
    }

    private suspend fun Call.await(): Response = suspendCancellableCoroutine { cont ->
        enqueue(object : Callback {
            override fun onResponse(call: Call, response: Response) = cont.resume(response)
            override fun onFailure(call: Call, e: IOException) {
                if (cont.isActive) cont.resumeWithException(e)
            }
        })
        cont.invokeOnCancellation { cancel() }
    }

    private suspend fun exec(req: Request): JSONObject = withContext(Dispatchers.IO) {
        client.newCall(req).await().use { resp ->
            val body = resp.body.string()
            val json = try {
                JSONObject(body)
            } catch (e: Exception) {
                // Typical with Cloudflare Access: an HTML login page instead of JSON.
                val hint = if (resp.code in listOf(302, 401, 403)) " — kiểm tra custom headers (Cloudflare Access?)" else ""
                throw ApiException(resp.code, "bad_response", "Server trả về HTTP ${resp.code} không phải JSON$hint")
            }
            if (!resp.isSuccessful || !json.optBoolean("ok", false)) {
                throw ApiException(
                    http = resp.code,
                    code = json.optString("error", "http_${resp.code}"),
                    message = json.optString("message", "HTTP ${resp.code}"),
                    retryAfterSec = json.optInt("retry_after", -1).takeIf { it >= 0 },
                    ticket = json.optString("ticket").takeIf { it.isNotEmpty() },
                    timeoutSec = json.optInt("timeout_sec", -1).takeIf { it > 0 },
                )
            }
            json
        }
    }

    private class Timed(val json: JSONObject, val clockOffsetMs: Long?)

    /** Like [exec], and estimates the clock offset from "server_time". */
    private suspend fun execTimed(req: Request): Timed {
        val t0 = System.currentTimeMillis()
        val json = exec(req)
        val t1 = System.currentTimeMillis()
        val server = json.optLong("server_time", 0L)
        val offset = if (server > 0 && t1 - t0 <= 3_000) server - (t0 + t1) / 2 else null
        return Timed(json, offset)
    }

    private fun codeBody(kid: String, code: String) =
        JSONObject().put("kid", kid).put("code", code).toString().toRequestBody(JSON)

    suspend fun health(): ServerClock = execTimed(request("/api/v1/health").get().build()).let {
        ServerClock(it.json.optLong("server_time"), it.clockOffsetMs)
    }

    suspend fun targetStatus(): TargetStatusResponse =
        execTimed(request("/api/v1/status").get().build()).let { t ->
            val it = t.json
            TargetStatusResponse(
                online = it.optBoolean("online"),
                via = it.optString("via"),
                target = it.optString("target"),
                wakeActive = it.optBoolean("wake_active"),
                serverTime = it.optLong("server_time"),
                clockOffsetMs = t.clockOffsetMs,
            )
        }

    suspend fun rateLimit(): RateLimit = execTimed(request("/api/v1/ratelimit").get().build()).let { t ->
        val it = t.json
        val cd = it.optJSONObject("cooldown") ?: JSONObject()
        val fl = it.optJSONObject("failures") ?: JSONObject()
        RateLimit(
            clockOffsetMs = t.clockOffsetMs,
            serverTime = it.optLong("server_time"),
            cooldownLimitSec = cd.optInt("limit_sec", 60),
            cooldownRetryAfterSec = cd.optInt("retry_after"),
            lastWakeAt = if (cd.isNull("last_wake_at")) null else cd.optLong("last_wake_at"),
            failures = fl.optInt("count"),
            maxFailures = fl.optInt("max"),
            blocked = fl.optBoolean("blocked"),
            blockedRetryAfterSec = fl.optInt("retry_after"),
            wakeActive = it.optBoolean("wake_active"),
        )
    }

    suspend fun check(kid: String, code: String): CheckResult =
        execTimed(request("/api/v1/totp/check").post(codeBody(kid, code)).build()).let {
            CheckResult(it.json.optInt("offset_steps"), it.json.optLong("server_time"),
                it.json.optString("target"), it.clockOffsetMs)
        }

    suspend fun wake(kid: String, code: String): WakeStarted =
        exec(request("/api/v1/wake").post(codeBody(kid, code)).build()).let {
            WakeStarted(
                wakeId = it.optString("wake_id"),
                ticket = it.getString("ticket"),
                wsPath = it.optString("ws_path", "/api/v1/wake/ws"),
                statusPath = it.optString("status_path", "/api/v1/wake/status"),
                timeoutSec = it.optInt("timeout_sec", 180),
                cooldownSec = it.optInt("cooldown_sec", 60),
                target = it.optString("target"),
            )
        }

    /** One WebSocket session; completes when the server closes the socket. */
    private fun webSocket(path: String, ticket: String): Flow<WakeStatus> = callbackFlow {
        val u = url(path).toHttpUrl().newBuilder().addQueryParameter("ticket", ticket).build()
        val ws = client.newWebSocket(request("").url(u).build(), object : WebSocketListener() {
            override fun onMessage(webSocket: WebSocket, text: String) {
                runCatching { WakeStatus.parse(text) }.onSuccess { trySend(it) }
            }

            override fun onClosing(webSocket: WebSocket, code: Int, reason: String) {
                webSocket.close(1000, null)
                close()
            }

            override fun onClosed(webSocket: WebSocket, code: Int, reason: String) {
                close()
            }

            override fun onFailure(webSocket: WebSocket, t: Throwable, response: Response?) {
                val msg = response?.let { "HTTP ${it.code}" } ?: t.message ?: t.javaClass.simpleName
                close(IOException("WebSocket lỗi: $msg", t))
            }
        })
        awaitClose { ws.cancel() }
    }

    private suspend fun pollOnce(path: String, ticket: String): WakeStatus {
        val u = url(path).toHttpUrl().newBuilder().addQueryParameter("ticket", ticket).build()
        return withContext(Dispatchers.IO) {
            client.newCall(request("").url(u).get().build()).await().use { resp ->
                val body = resp.body.string()
                if (!resp.isSuccessful) {
                    val j = runCatching { JSONObject(body) }.getOrNull()
                    throw ApiException(resp.code, j?.optString("error") ?: "http_${resp.code}",
                        j?.optString("message") ?: "HTTP ${resp.code}")
                }
                WakeStatus.parse(body)
            }
        }
    }

    /**
     * Streams status until a terminal state. Uses WebSocket; reconnects on
     * drops (switching Wi-Fi ↔ 4G); after 3 failed connects falls back to HTTP
     * polling once per second. The caller applies the overall timeout.
     */
    fun watch(ticket: String, wsPath: String, statusPath: String): Flow<WakeStatus> = channelFlow {
        var failures = 0
        var lastError: Exception? = null
        while (isActive && failures < 3) {
            var terminal = false
            try {
                webSocket(wsPath, ticket).collect {
                    send(it)
                    if (it.terminal) terminal = true
                }
                if (terminal) return@channelFlow
                failures++ // closed without a final state
            } catch (e: IOException) {
                lastError = e
                failures++
            }
            delay(1000L * failures)
        }
        // Fallback: plain HTTP polling.
        while (isActive) {
            val st = try {
                pollOnce(statusPath, ticket)
            } catch (e: ApiException) {
                throw e
            } catch (e: IOException) {
                lastError = e
                null
            }
            if (st != null) {
                send(st.copy(message = st.message + " (HTTP)"))
                if (st.terminal) return@channelFlow
            }
            delay(1000)
        }
        lastError?.let { throw it }
    }
}
