package com.wakepc.client.ui

import androidx.activity.compose.BackHandler
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Add
import androidx.compose.material.icons.filled.Delete
import androidx.compose.material3.AlertDialog
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.CircularProgressIndicator
import androidx.compose.material3.ExperimentalMaterial3Api
import androidx.compose.material3.HorizontalDivider
import androidx.compose.material3.Icon
import androidx.compose.material3.IconButton
import androidx.compose.material3.MaterialTheme
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Scaffold
import androidx.compose.material3.Text
import androidx.compose.material3.TextButton
import androidx.compose.material3.TopAppBar
import androidx.compose.material3.TopAppBarDefaults
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateListOf
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.rememberCoroutineScope
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.input.PasswordVisualTransformation
import androidx.compose.ui.text.input.VisualTransformation
import androidx.compose.ui.unit.dp
import androidx.fragment.app.FragmentActivity
import com.wakepc.client.BuildConfigInfo
import com.wakepc.client.data.Header
import com.wakepc.client.security.AuthCancelledException
import com.wakepc.client.security.KeyInvalidatedException
import com.wakepc.client.security.authorizeCode
import com.wakepc.client.ui.theme.Danger
import com.wakepc.client.ui.theme.Muted
import com.wakepc.client.ui.theme.Panel
import com.wakepc.client.ui.theme.Warn
import kotlinx.coroutines.launch

private class HeaderRow(name: String, value: String) {
    var name by mutableStateOf(name)
    var value by mutableStateOf(value)
    var reveal by mutableStateOf(false)
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun SettingsScreen(
    state: UiState,
    vm: WakeViewModel,
    activity: FragmentActivity,
    onBack: () -> Unit,
    onResetToken: () -> Unit,
) {
    val scope = rememberCoroutineScope()
    var baseUrl by rememberSaveable { mutableStateOf(state.baseUrl) }
    val rows = remember { mutableStateListOf<HeaderRow>().apply { state.headers.forEach { add(HeaderRow(it.name, it.value)) } } }
    var saveError by remember { mutableStateOf<String?>(null) }
    var saved by remember { mutableStateOf(false) }
    var testResult by remember { mutableStateOf<String?>(null) }
    var testing by remember { mutableStateOf(false) }
    var confirmReset by remember { mutableStateOf(false) }

    fun save(): Boolean {
        val err = vm.saveSettings(baseUrl, rows.map { Header(it.name, it.value) })
        saveError = err
        saved = err == null
        return err == null
    }

    fun leave() {
        if (save()) onBack()
    }
    BackHandler(onBack = ::leave)

    fun runTest(block: suspend () -> String) {
        if (!save()) return
        testing = true
        testResult = null
        scope.launch {
            testResult = try {
                block()
            } catch (e: AuthCancelledException) {
                "Đã huỷ xác thực"
            } catch (e: KeyInvalidatedException) {
                e.message
            } catch (e: Exception) {
                "Lỗi: ${e.message}"
            } finally {
                testing = false
            }
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text("Cài đặt", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    IconButton(onClick = ::leave) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Quay lại") }
                },
                colors = TopAppBarDefaults.topAppBarColors(containerColor = Color.Transparent),
            )
        },
    ) { pad ->
        Column(
            Modifier
                .fillMaxSize()
                .padding(pad)
                .imePadding()
                .verticalScroll(rememberScrollState())
                .padding(horizontal = 20.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(14.dp),
        ) {
            Section("Máy chủ")
            OutlinedTextField(
                value = baseUrl,
                onValueChange = { baseUrl = it.trim(); saved = false },
                label = { Text("Base URL") },
                placeholder = { Text("https://wake.example.com") },
                singleLine = true,
                keyboardOptions = KeyboardOptions(keyboardType = KeyboardType.Uri, autoCorrectEnabled = false),
                modifier = Modifier.fillMaxWidth(),
            )
            if (baseUrl.startsWith("http://")) {
                Text(
                    "⚠ http:// không mã hoá — chỉ nên dùng trong mạng LAN. Qua Internet hãy dùng https:// (Cloudflare Tunnel).",
                    color = Warn, style = MaterialTheme.typography.bodySmall,
                )
            }

            Section("Custom headers")
            Text(
                "Gửi kèm mọi request (cả WebSocket). Ví dụ Cloudflare Access service token: " +
                    "CF-Access-Client-Id và CF-Access-Client-Secret. Lưu mã hoá bằng Android Keystore.",
                color = Muted, style = MaterialTheme.typography.bodySmall,
            )
            rows.forEachIndexed { i, row ->
                Card(colors = CardDefaults.cardColors(containerColor = Panel)) {
                    Column(Modifier.padding(12.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                        Row(verticalAlignment = Alignment.CenterVertically) {
                            OutlinedTextField(
                                value = row.name,
                                onValueChange = { row.name = it.trim(); saved = false },
                                label = { Text("Tên header") },
                                singleLine = true,
                                textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                                modifier = Modifier.weight(1f),
                            )
                            IconButton(onClick = { rows.removeAt(i); saved = false }) {
                                Icon(Icons.Filled.Delete, "Xoá header", tint = Danger)
                            }
                        }
                        OutlinedTextField(
                            value = row.value,
                            onValueChange = { row.value = it; saved = false },
                            label = { Text("Giá trị") },
                            singleLine = true,
                            visualTransformation = if (row.reveal) VisualTransformation.None else PasswordVisualTransformation(),
                            textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace),
                            trailingIcon = {
                                TextButton(onClick = { row.reveal = !row.reveal }) { Text(if (row.reveal) "Ẩn" else "Hiện") }
                            },
                            modifier = Modifier.fillMaxWidth(),
                        )
                    }
                }
            }
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(onClick = { rows.add(HeaderRow("", "")); saved = false }) {
                    Icon(Icons.Filled.Add, null)
                    Text(" Thêm header")
                }
                if (rows.none { it.name.startsWith("CF-Access", true) }) {
                    TextButton(onClick = {
                        rows.add(HeaderRow("CF-Access-Client-Id", ""))
                        rows.add(HeaderRow("CF-Access-Client-Secret", ""))
                        saved = false
                    }) { Text("+ Cloudflare Access") }
                }
            }
            Button(onClick = { save() }, modifier = Modifier.fillMaxWidth()) {
                Text(if (saved) "Đã lưu ✓" else "Lưu")
            }
            saveError?.let { Text(it, color = Danger) }

            HorizontalDivider()
            Section("Kiểm tra")
            Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                OutlinedButton(enabled = !testing && baseUrl.isNotBlank(), onClick = { runTest { vm.testConnection() } }) {
                    Text("Kết nối")
                }
                Button(
                    enabled = !testing && baseUrl.isNotBlank() && state.paired != null,
                    onClick = {
                        val key = state.paired ?: return@Button
                        runTest {
                            val code = activity.authorizeCode(key.params, "Kiểm tra đồng bộ", "Xác thực để tạo mã thử (không bật máy)", vm.clockOffsetMs())
                            vm.testSync(code)
                        }
                    },
                ) { Text("Đồng bộ TOTP") }
                if (testing) CircularProgressIndicator(Modifier.padding(start = 4.dp))
            }
            testResult?.let { Text(it) }

            HorizontalDivider()
            Section("Token")
            state.paired?.let { k ->
                InfoLine("Máy", k.targetName)
                InfoLine("Key id", k.kid)
                InfoLine("Thuật toán", k.params.describe())
            }
            OutlinedButton(onClick = { confirmReset = true }, modifier = Modifier.fillMaxWidth()) {
                Text("Reset token (quét lại QR)", color = Danger)
            }

            Spacer(Modifier.height(8.dp))
            Text("WakePC ${BuildConfigInfo.versionName(activity)}", color = Muted, style = MaterialTheme.typography.bodySmall)
            Spacer(Modifier.height(24.dp))
        }
    }

    if (confirmReset) {
        AlertDialog(
            onDismissRequest = { confirmReset = false },
            title = { Text("Ghép cặp lại?") },
            text = { Text("Mở lại màn hình quét QR / nhập token. Token hiện tại chỉ bị thay khi bạn lưu token mới.") },
            confirmButton = {
                TextButton(onClick = { confirmReset = false; save(); onResetToken() }) { Text("Tiếp tục") }
            },
            dismissButton = { TextButton(onClick = { confirmReset = false }) { Text("Huỷ") } },
        )
    }
}

@Composable
private fun Section(title: String) {
    Text(title.uppercase(), style = MaterialTheme.typography.labelMedium, color = Muted)
}

@Composable
private fun InfoLine(label: String, value: String) {
    Row(Modifier.fillMaxWidth()) {
        Text(label, color = Muted, modifier = Modifier.weight(0.35f))
        Text(value, fontFamily = FontFamily.Monospace, modifier = Modifier.weight(0.65f))
    }
}
