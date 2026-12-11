package com.wakepc.client.ui

import androidx.biometric.BiometricPrompt
import androidx.compose.animation.animateColorAsState
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.CircleShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.Check
import androidx.compose.material.icons.filled.Settings
import androidx.compose.material3.Button
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.semantics.contentDescription
import androidx.compose.ui.semantics.semantics
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.wakepc.client.R
import com.wakepc.client.security.AuthCancelledException
import com.wakepc.client.security.KeyInvalidatedException
import com.wakepc.client.security.authorizeCode
import com.wakepc.client.ui.theme.Accent
import com.wakepc.client.ui.theme.AccentInk
import com.wakepc.client.ui.theme.Danger
import com.wakepc.client.ui.theme.Line
import com.wakepc.client.ui.theme.Muted
import com.wakepc.client.ui.theme.Panel
import com.wakepc.client.ui.theme.Warn
import kotlinx.coroutines.launch

private val USER_CANCEL_CODES = setOf(
    BiometricPrompt.ERROR_USER_CANCELED,
    BiometricPrompt.ERROR_NEGATIVE_BUTTON,
    BiometricPrompt.ERROR_CANCELED,
)

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun HomeScreen(
    state: UiState,
    vm: WakeViewModel,
    activity: FragmentActivity,
    onOpenSettings: () -> Unit,
    onRepair: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    val key = state.paired ?: return
    val target = key.targetName

    // Refresh cooldown / lockout from the server whenever the app comes back.
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) { vm.syncRateLimit() }

    fun press() {
        if (!state.canWake) return
        scope.launch {
            try {
                val code = activity.authorizeCode(key.params, "Bật $target", "Xác thực để gửi lệnh bật máy", vm.clockOffsetMs())
                vm.startWake(code)
            } catch (e: AuthCancelledException) {
                if (e.code !in USER_CANCEL_CODES) vm.authFailed(e.message ?: "Xác thực thất bại")
            } catch (e: KeyInvalidatedException) {
                vm.authFailed(e.message ?: "Token không dùng được", needsRepair = true)
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = {
                    Column {
                        Text("WakePC", fontWeight = FontWeight.Bold)
                        Text(target, style = MaterialTheme.typography.bodySmall, color = Muted)
                    }
                },
                actions = {
                    IconButton(onClick = onOpenSettings) { Icon(Icons.Filled.Settings, "Cài đặt") }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent),
            )
        },
    ) { pad ->
        Column(
            modifier = Modifier.fillMaxSize().padding(pad).padding(horizontal = 24.dp),
            horizontalAlignment = Alignment.CenterHorizontally,
        ) {
            if (state.insecure) {
                Spacer(Modifier.height(8.dp))
                Banner(
                    "Đang dùng http:// (không mã hoá) — mã và header gửi đi dạng rõ. " +
                        "Chỉ nên dùng trong LAN; qua Internet hãy dùng https://.",
                    Warn,
                )
            }
            Column(
                modifier = Modifier.fillMaxWidth().weight(1f).padding(vertical = 24.dp),
                horizontalAlignment = Alignment.CenterHorizontally,
                verticalArrangement = Arrangement.Center,
            ) {
                PowerButton(state = state, onClick = ::press)
                Spacer(Modifier.height(36.dp))
                StatusArea(state, target, onOpenSettings, onRepair, onDismiss = vm::dismissResult)
            }
        }
    }
}

@Composable
private fun PowerButton(state: UiState, onClick: () -> Unit) {
    val phase = state.phase
    val enabled = state.canWake
    val bg by animateColorAsState(
        when {
            phase is Phase.Success -> Accent
            phase is Phase.Failed && enabled -> Panel
            enabled -> Accent
            else -> Panel
        }, label = "bg",
    )
    val fg = when {
        phase is Phase.Success -> AccentInk
        enabled && phase !is Phase.Failed -> AccentInk
        enabled -> Accent
        else -> Muted
    }
    Box(contentAlignment = Alignment.Center, modifier = Modifier.size(240.dp)) {
        if (phase is Phase.Waiting || phase is Phase.Sending) {
            val st = (phase as? Phase.Waiting)?.status
            if (st != null && st.timeoutMs > 0) {
                CircularProgressIndicator(
                    progress = { (st.elapsedMs.toFloat() / st.timeoutMs).coerceIn(0f, 1f) },
                    modifier = Modifier.size(232.dp), strokeWidth = 5.dp, color = Accent, trackColor = Line,
                )
            }
            CircularProgressIndicator(modifier = Modifier.size(214.dp), strokeWidth = 3.dp, color = Accent.copy(alpha = .5f))
        }
        Surface(
            onClick = onClick,
            enabled = enabled,
            shape = CircleShape,
            color = bg,
            border = if (bg == Panel) androidx.compose.foundation.BorderStroke(2.dp, Line) else null,
            modifier = Modifier.size(196.dp).semantics { contentDescription = "Bật máy" },
            shadowElevation = if (enabled) 8.dp else 0.dp,
        ) {
            Box(contentAlignment = Alignment.Center) {
                if (phase is Phase.Success) {
                    Icon(Icons.Filled.Check, null, tint = fg, modifier = Modifier.size(96.dp))
                } else {
                    Icon(painterResource(R.drawable.ic_power), null, tint = fg, modifier = Modifier.size(88.dp))
                }
            }
        }
    }
}

@Composable
private fun StatusArea(
    state: UiState,
    target: String,
    onOpenSettings: () -> Unit,
    onRepair: () -> Unit,
    onDismiss: () -> Unit,
) {
    Column(horizontalAlignment = Alignment.CenterHorizontally, modifier = Modifier.fillMaxWidth()) {
        when (val p = state.phase) {
            Phase.Idle -> when {
                state.baseUrl.isBlank() -> {
                    Headline("Chưa cấu hình Base URL")
                    Spacer(Modifier.height(12.dp))
                    Button(onClick = onOpenSettings) { Text("Mở cài đặt") }
                }
                state.cooldownLeftSec > 0 && state.lockedOut -> {
                    Headline("Tạm khoá do sai mã nhiều lần", color = Warn)
                    Sub("Thử lại sau ${state.cooldownLeftSec}s")
                }
                state.cooldownLeftSec > 0 -> {
                    Headline("Vừa gửi lệnh bật")
                    Sub("Có thể bật lại sau ${state.cooldownLeftSec}s")
                }
                else -> {
                    Headline("Chạm để bật $target")
                    Sub("Cần xác thực vân tay hoặc mã PIN")
                }
            }

            Phase.Sending -> {
                Headline("Đang gửi lệnh…")
            }

            is Phase.Waiting -> {
                val st = p.status
                Headline(st?.message ?: "Đang kết nối để theo dõi…")
                if (st != null) {
                    Sub("${st.elapsedMs / 1000}s / ${st.timeoutMs / 1000}s · lần thử ${st.attempts}")
                }
            }

            is Phase.Success -> {
                Headline(p.message, color = Accent)
                if (p.via.isNotBlank()) Sub("Phản hồi qua ${p.via}")
            }

            is Phase.Failed -> {
                Headline(p.message, color = Danger)
                if (state.cooldownLeftSec > 0) Sub("Có thể thử lại sau ${state.cooldownLeftSec}s")
                Spacer(Modifier.height(16.dp))
                Row {
                    if (p.needsRepair) {
                        Button(onClick = onRepair) { Text("Ghép cặp lại") }
                        Spacer(Modifier.width(12.dp))
                    }
                    OutlinedButton(onClick = onDismiss) { Text("Đóng") }
                }
            }
        }
    }
}

@Composable
private fun Headline(text: String, color: Color = MaterialTheme.colorScheme.onBackground) {
    Text(text, style = MaterialTheme.typography.titleMedium, color = color, textAlign = TextAlign.Center)
}

@Composable
private fun Sub(text: String) {
    Spacer(Modifier.height(6.dp))
    Text(text, style = MaterialTheme.typography.bodyMedium, color = Muted, textAlign = TextAlign.Center)
}
