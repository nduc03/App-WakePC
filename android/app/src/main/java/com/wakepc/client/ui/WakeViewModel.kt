package com.wakepc.client.ui

import android.app.Application
import android.app.KeyguardManager
import androidx.core.content.getSystemService
import androidx.lifecycle.AndroidViewModel
import androidx.lifecycle.viewModelScope
import com.wakepc.client.data.ActiveWake
import com.wakepc.client.data.AppPrefs
import com.wakepc.client.data.Header
import com.wakepc.client.data.PairedKey
import com.wakepc.client.net.ApiException
import com.wakepc.client.net.RateLimit
import com.wakepc.client.net.WakeApi
import com.wakepc.client.net.WakeStatus
import com.wakepc.client.security.TotpKeyStore
import com.wakepc.client.totp.PairingInfo
import kotlinx.coroutines.Job
import kotlinx.coroutines.TimeoutCancellationException
import kotlinx.coroutines.delay
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch
import kotlinx.coroutines.withTimeout
import java.io.IOException
import kotlin.math.abs
import kotlin.math.ceil

sealed interface Phase {
    data object Idle : Phase
    data object Sending : Phase
    data class Waiting(val status: WakeStatus?) : Phase
    data class Success(val message: String, val via: String = "") : Phase
    data class Failed(val message: String, val needsRepair: Boolean = false) : Phase
}

sealed interface TargetStatus {
    data object Unknown : TargetStatus
    data object Checking : TargetStatus
    data class Online(val via: String = "") : TargetStatus
    data object Offline : TargetStatus
}

data class UiState(
    val paired: PairedKey? = null,
    val baseUrl: String = "",
    val headers: List<Header> = emptyList(),
    val phase: Phase = Phase.Idle,
    val cooldownLeftSec: Int = 0,
    /** The countdown is a wrong-code lockout rather than the wake cooldown. */
    val lockedOut: Boolean = false,
    val targetStatus: TargetStatus = TargetStatus.Unknown,
    val statusCheckFailed: Boolean = false,
) {
    val insecure get() = baseUrl.startsWith("http://", ignoreCase = true)
    val busy get() = phase is Phase.Sending || phase is Phase.Waiting
    val targetOnline get() = targetStatus is TargetStatus.Online
    val checkingTarget get() = targetStatus is TargetStatus.Checking
    val canWake get() = paired != null && baseUrl.isNotBlank() && !busy && !checkingTarget && !targetOnline && cooldownLeftSec <= 0
}

class WakeViewModel(app: Application) : AndroidViewModel(app) {
    private val prefs = AppPrefs(app)
    private val _state = MutableStateFlow(UiState())
    val state: StateFlow<UiState> = _state.asStateFlow()

    private var cooldownJob: Job? = null
    private var sendJob: Job? = null
    private var watchJob: Job? = null
    private var rateLimitJob: Job? = null
    private var targetStatusJob: Job? = null
    private var inForeground = true

    init {
        reload()
        startCooldownTicker()
        if (!resumeActiveWake()) {
            syncRateLimit()
            checkTargetStatus()
        }
    }

    fun onAppStart() {
        inForeground = true
        startCooldownTicker()
        if (resumeActiveWake()) return
        syncRateLimit()
        checkTargetStatus()
    }

    fun onAppStop() {
        inForeground = false
        // Pause live WebSocket/HTTP watching while backgrounded so Android's
        // background network restrictions do not kill or degrade the session.
        // prefs.activeWake stays persisted so onAppStart() (or a cold restart)
        // reconnects immediately and picks up the server's live elapsed time.
        if (prefs.activeWake != null && _state.value.phase is Phase.Waiting) {
            watchJob?.cancel()
            watchJob = null
        }
    }

    fun reload() {
        val paired = prefs.pairedKey?.takeIf { TotpKeyStore.hasKey() }
        _state.update { it.copy(paired = paired, baseUrl = prefs.baseUrl, headers = prefs.headers) }
    }

    private fun api() = WakeApi(prefs.baseUrl, prefs.headers)

    // ------------------------------------------------------------ pairing

    /** Returns an error message, or null on success. */
    fun pair(info: PairingInfo): String? {
        val km = getApplication<Application>().getSystemService<KeyguardManager>()
        if (km?.isDeviceSecure != true) {
            info.secret.fill(0)
            return "Hãy đặt mã PIN/mật khẩu (và vân tay nếu có) cho điện thoại trước — token được khoá bằng khoá màn hình."
        }
        return try {
            TotpKeyStore.delete()
            TotpKeyStore.import(info.secret, info.params)
            prefs.pairedKey = PairedKey(info.kid, info.params, info.name)
            // The app talks to exactly one server; the QR carries its Base URL
            // (set in the admin UI), so it wins — unless it is still the
            // example.com placeholder.
            info.baseUrl?.takeUnless { isPlaceholderUrl(it) }?.let { prefs.baseUrl = it }
            prefs.cameraDenials = 0
            reload()
            _state.update { it.copy(phase = Phase.Idle, targetStatus = TargetStatus.Unknown, statusCheckFailed = false) }
            syncRateLimit()
            checkTargetStatus(force = true)
            null
        } catch (e: Exception) {
            "Không lưu được token vào Keystore: ${e.message}"
        }
    }

    fun unpair() {
        watchJob?.cancel()
        watchJob = null
        prefs.activeWake = null
        TotpKeyStore.delete()
        prefs.pairedKey = null
        _state.update { it.copy(phase = Phase.Idle, targetStatus = TargetStatus.Unknown, statusCheckFailed = false) }
        reload()
    }

    var cameraDenials: Int
        get() = prefs.cameraDenials
        set(v) {
            prefs.cameraDenials = v
        }

    // ------------------------------------------------------------ settings

    fun saveSettings(baseUrl: String, headers: List<Header>): String? {
        val url = baseUrl.trim().trimEnd('/')
        if (url.isNotEmpty()) {
            try {
                WakeApi(url, emptyList())
            } catch (e: Exception) {
                return e.message ?: "Base URL không hợp lệ"
            }
        }
        val bad = headers.firstOrNull { h ->
            h.name.isNotBlank() && !h.name.trim().all { it.isLetterOrDigit() || it in "-_" }
        }
        if (bad != null) return "Tên header \"${bad.name}\" không hợp lệ"
        prefs.baseUrl = url
        prefs.headers = headers.filter { it.name.isNotBlank() }
        reload()
        syncRateLimit()
        checkTargetStatus(force = true)
        return null
    }

    /** Server − phone clock, applied when computing codes. */
    fun clockOffsetMs(): Long = prefs.clockOffsetMs

    private fun recordClock(offsetMs: Long?) {
        if (offsetMs != null) prefs.clockOffsetMs = offsetMs
    }

    /** offsetMs = server − phone: negative means the phone clock is ahead. */
    private fun describeDrift(offsetMs: Long): String {
        val sec = "%.1f".format(abs(offsetMs) / 1000.0)
        return when {
            abs(offsetMs) < 500 -> "Giờ điện thoại khớp server."
            offsetMs < 0 -> "Giờ điện thoại nhanh $sec s so với server (app tự bù)."
            else -> "Giờ điện thoại chậm $sec s so với server (app tự bù)."
        }
    }

    suspend fun testConnection(): String = try {
        val a = api()
        val clock = a.health()
        recordClock(clock.clockOffsetMs)
        val drift = clock.clockOffsetMs ?: (clock.serverTime - System.currentTimeMillis())
        val rl = a.rateLimit()
        applyRateLimit(rl)
        val target = runCatching { a.targetStatus() }.getOrNull()
        if (target != null) {
            recordClock(target.clockOffsetMs)
            if (!_state.value.busy) {
                _state.update {
                    it.copy(
                        targetStatus = if (target.online) TargetStatus.Online(target.via) else TargetStatus.Offline,
                        statusCheckFailed = false,
                    )
                }
            }
        }
        buildString {
            append("Kết nối OK. ${describeDrift(drift)}\n")
            if (rl.cooldownRetryAfterSec > 0) append("Còn ${rl.cooldownRetryAfterSec}s mới bật lại được")
            else append("Sẵn sàng bật (giới hạn 1 lần / ${rl.cooldownLimitSec}s)")
            append(" · sai mã ${rl.failures}/${rl.maxFailures}")
            if (rl.blocked) append(" — đang bị khoá ${rl.blockedRetryAfterSec}s")
            if (target != null) {
                append("\n")
                if (target.online) {
                    append("Trạng thái máy: đang bật")
                    if (target.via.isNotBlank()) append(" (${target.via})")
                } else {
                    append("Trạng thái máy: đang tắt")
                }
            }
        }
    } catch (e: Exception) {
        "Lỗi: ${describe(e)}"
    }

    /**
     * Probes the target via GET /api/v1/status so the home screen knows whether
     * the PC is already on and can style/disable the wake button accordingly.
     */
    fun checkTargetStatus(force: Boolean = false) {
        if (prefs.baseUrl.isBlank() || _state.value.busy) return
        if (!force && targetStatusJob?.isActive == true) return
        targetStatusJob?.cancel()
        targetStatusJob = viewModelScope.launch {
            _state.update { it.copy(targetStatus = TargetStatus.Checking, statusCheckFailed = false) }
            val res = try {
                api().targetStatus()
            } catch (e: Exception) {
                _state.update {
                    if (it.targetStatus is TargetStatus.Checking) {
                        it.copy(targetStatus = TargetStatus.Unknown, statusCheckFailed = true)
                    } else it
                }
                return@launch
            }
            recordClock(res.clockOffsetMs)
            if (!_state.value.busy) {
                _state.update {
                    it.copy(
                        targetStatus = if (res.online) TargetStatus.Online(res.via) else TargetStatus.Offline,
                        statusCheckFailed = false,
                    )
                }
            }
        }
    }

    /**
     * Pulls both limits from the server (no code needed, not counted as an
     * attempt). The server is authoritative when reachable — e.g. a wake sent
     * from another device, or limits edited in the DB; offline we keep the
     * local countdown.
     */
    fun syncRateLimit() {
        if (prefs.baseUrl.isBlank() || _state.value.busy || rateLimitJob?.isActive == true) return
        rateLimitJob = viewModelScope.launch {
            val rl = try {
                api().rateLimit()
            } catch (e: Exception) {
                return@launch
            }
            if (!_state.value.busy) applyRateLimit(rl)
        }
    }

    private fun applyRateLimit(rl: RateLimit) {
        recordClock(rl.clockOffsetMs)
        val locked = rl.blocked && rl.blockedRetryAfterSec >= rl.cooldownRetryAfterSec
        val sec = if (locked) rl.blockedRetryAfterSec else rl.cooldownRetryAfterSec
        prefs.cooldownUntil = System.currentTimeMillis() + sec * 1000L
        _state.update { it.copy(lockedOut = locked && sec > 0) }
        startCooldownTicker()
    }

    suspend fun testSync(code: String): String = try {
        val r = api().check(prefs.pairedKey!!.kid, code)
        recordClock(r.clockOffsetMs)
        val drift = r.clockOffsetMs ?: (r.serverTime - System.currentTimeMillis())
        val offset = when {
            r.offsetSteps == 0 -> "khớp chính xác"
            else -> "lệch ${abs(r.offsetSteps)} chu kỳ (vẫn chấp nhận)"
        }
        "TOTP đã đồng bộ ✓ — ${r.target}: $offset. ${describeDrift(drift)}"
    } catch (e: Exception) {
        "Chưa đồng bộ: ${describe(e)}"
    }

    // ------------------------------------------------------------ wake

    fun startWake(code: String) {
        val key = prefs.pairedKey ?: return
        if (_state.value.busy) return
        targetStatusJob?.cancel()
        sendJob = viewModelScope.launch {
            _state.update { it.copy(phase = Phase.Sending) }
            try {
                val started = api().wake(key.kid, code)
                setCooldown(started.cooldownSec * 1000L)
                val deadline = System.currentTimeMillis() + (started.timeoutSec + 15) * 1000L
                beginWatch(ActiveWake(started.ticket, started.wsPath, started.statusPath, deadline))
            } catch (e: ApiException) {
                when (e.code) {
                    "cooldown" -> {
                        setCooldown((e.retryAfterSec ?: 60) * 1000L)
                        if (e.ticket != null) {
                            // Somebody already woke it; follow that session.
                            val deadline = System.currentTimeMillis() + ((e.timeoutSec ?: 180) + 15) * 1000L
                            beginWatch(ActiveWake(e.ticket, "/api/v1/wake/ws", "/api/v1/wake/status", deadline))
                        } else {
                            fail(e.message ?: "Đang trong thời gian chờ")
                        }
                    }
                    "too_many_failures" -> {
                        setCooldown((e.retryAfterSec ?: 60) * 1000L)
                        _state.update { it.copy(lockedOut = true) }
                        fail(e.message ?: "Bị khoá tạm thời")
                    }
                    "unknown_key" -> fail(e.message ?: "Token đã bị reset", needsRepair = true)
                    else -> fail(describe(e))
                }
            } catch (e: Exception) {
                fail(describe(e))
            }
        }
    }

    private fun beginWatch(active: ActiveWake) {
        prefs.activeWake = active
        if (!inForeground) {
            _state.update { it.copy(phase = Phase.Waiting(null)) }
            return
        }
        watchJob?.cancel()
        watchJob = viewModelScope.launch { watch(active.ticket, active.wsPath, active.statusPath, active.deadline) }
    }

    fun authFailed(message: String, needsRepair: Boolean = false) {
        if (needsRepair) fail(message, true) else _state.update { it.copy(phase = Phase.Failed(message)) }
    }

    fun dismissResult() {
        if (!_state.value.busy) _state.update { it.copy(phase = Phase.Idle) }
    }

    private fun resumeActiveWake(): Boolean {
        if (_state.value.phase is Phase.Sending) return true
        val a = prefs.activeWake ?: return false
        if (System.currentTimeMillis() > a.deadline || prefs.baseUrl.isBlank()) {
            prefs.activeWake = null
            if (_state.value.phase is Phase.Waiting) {
                _state.update { it.copy(phase = Phase.Idle) }
            }
            return false
        }
        if (watchJob?.isActive == true) return true
        watchJob = viewModelScope.launch { watch(a.ticket, a.wsPath, a.statusPath, a.deadline) }
        return true
    }

    private suspend fun watch(ticket: String, wsPath: String, statusPath: String, deadline: Long) {
        _state.update { it.copy(phase = Phase.Waiting(null)) }
        var succeeded = false
        try {
            withTimeout((deadline - System.currentTimeMillis()).coerceAtLeast(1_000L)) {
                api().watch(ticket, wsPath, statusPath).collect { st ->
                    when (st.state) {
                        "waking" -> _state.update { it.copy(phase = Phase.Waiting(st)) }
                        "online" -> {
                            succeeded = true
                            _state.update {
                                it.copy(
                                    phase = Phase.Success(st.message.ifBlank { "Máy đã bật" }, st.via),
                                    targetStatus = TargetStatus.Online(st.via),
                                    statusCheckFailed = false,
                                )
                            }
                        }
                        "timeout" -> fail(st.message.ifBlank { "Hết thời gian chờ máy phản hồi" })
                        else -> fail(st.message.ifBlank { "Lỗi khi kiểm tra trạng thái" })
                    }
                }
            }
            if (_state.value.phase is Phase.Waiting) fail("Mất kết nối tới server trước khi có kết quả")
        } catch (e: TimeoutCancellationException) {
            fail("Quá thời gian chờ mà chưa thấy máy bật")
        } catch (e: ApiException) {
            fail(if (e.code == "unknown_ticket") "Phiên theo dõi đã hết hạn" else describe(e))
        } catch (e: IOException) {
            fail("Mất kết nối: ${e.message}")
        }
        // Reached only when the watch really ended (not when cancelled by
        // onAppStop() or ViewModel.onCleared()), so returning to the app or
        // restarting it can still resume an unfinished wake.
        prefs.activeWake = null
        if (succeeded) {
            delay(6_000) // show the success state, then back to the button
            _state.update { if (it.phase is Phase.Success) it.copy(phase = Phase.Idle) else it }
        } else {
            syncRateLimit()
            checkTargetStatus(force = true)
        }
    }

    private fun fail(message: String, needsRepair: Boolean = false) {
        _state.update { it.copy(phase = Phase.Failed(message, needsRepair)) }
    }

    private fun setCooldown(ms: Long) {
        val until = System.currentTimeMillis() + ms
        if (until > prefs.cooldownUntil) prefs.cooldownUntil = until
        startCooldownTicker()
    }

    private fun startCooldownTicker() {
        cooldownJob?.cancel()
        cooldownJob = viewModelScope.launch {
            while (true) {
                val left = ceil((prefs.cooldownUntil - System.currentTimeMillis()) / 1000.0).toInt().coerceAtLeast(0)
                _state.update { it.copy(cooldownLeftSec = left, lockedOut = it.lockedOut && left > 0) }
                if (left <= 0) break
                delay(250)
            }
        }
    }

    private fun describe(e: Exception): String = when (e) {
        is ApiException -> e.message ?: e.code
        is java.net.UnknownHostException -> "Không phân giải được tên miền (${e.message})"
        is java.net.ConnectException -> "Không kết nối được tới server"
        is java.net.SocketTimeoutException -> "Server không phản hồi (timeout)"
        is javax.net.ssl.SSLException -> "Lỗi TLS: ${e.message}"
        is IllegalArgumentException -> e.message ?: "Cấu hình không hợp lệ"
        else -> e.message ?: e.javaClass.simpleName
    }
}

/** example.com / .net / .org (RFC 2606): the server's not-yet-configured default. */
internal fun isPlaceholderUrl(url: String): Boolean {
    val host = runCatching { java.net.URI(url).host }.getOrNull()?.lowercase() ?: return false
    return listOf("example.com", "example.net", "example.org").any { host == it || host.endsWith(".$it") }
}
