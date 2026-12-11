package com.wakepc.client.ui

import android.Manifest
import android.content.ClipboardManager
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.border
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Box
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.aspectRatio
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.imePadding
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.text.KeyboardOptions
import androidx.compose.foundation.verticalScroll
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.automirrored.filled.ArrowBack
import androidx.compose.material.icons.filled.Edit
import androidx.compose.material.icons.filled.Warning
import androidx.compose.material3.Button
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.ExperimentalMaterial3Api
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
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.res.painterResource
import androidx.compose.ui.text.font.FontFamily
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.text.input.ImeAction
import androidx.compose.ui.text.input.KeyboardType
import androidx.compose.ui.text.style.TextAlign
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.content.ContextCompat
import androidx.core.content.getSystemService
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import com.wakepc.client.R
import com.wakepc.client.totp.Pairing
import com.wakepc.client.ui.theme.Accent
import com.wakepc.client.ui.theme.Danger
import com.wakepc.client.ui.theme.Line
import com.wakepc.client.ui.theme.Muted
import com.wakepc.client.ui.theme.Panel
import com.wakepc.client.ui.theme.Warn

private enum class PairMode { Choice, Scan, Manual }

private fun cameraGranted(ctx: Context) =
    ContextCompat.checkSelfPermission(ctx, Manifest.permission.CAMERA) == PackageManager.PERMISSION_GRANTED

private fun openAppSettings(ctx: Context) {
    ctx.startActivity(
        Intent(Settings.ACTION_APPLICATION_DETAILS_SETTINGS, Uri.fromParts("package", ctx.packageName, null))
            .addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
    )
}

@OptIn(ExperimentalMaterial3Api::class)
@Composable
fun PairingScreen(
    vm: WakeViewModel,
    activity: FragmentActivity,
    canCancel: Boolean,
    onPaired: () -> Unit,
    onCancel: () -> Unit,
) {
    val ctx = LocalContext.current
    var mode by rememberSaveable { mutableStateOf(PairMode.Choice) }
    var granted by remember { mutableStateOf(cameraGranted(ctx)) }
    var notice by rememberSaveable { mutableStateOf<String?>(null) }
    var error by rememberSaveable { mutableStateOf<String?>(null) }
    var manualText by rememberSaveable { mutableStateOf("") }
    var lastBadScan by remember { mutableStateOf<String?>(null) }

    // The user may grant the permission in system settings and come back.
    LifecycleEventEffect(Lifecycle.Event.ON_RESUME) {
        val now = cameraGranted(ctx)
        if (now && !granted) notice = null
        granted = now
    }

    fun submit(text: String): Boolean {
        val info = try {
            Pairing.parse(text)
        } catch (e: IllegalArgumentException) {
            error = e.message
            return false
        }
        val err = vm.pair(info)
        if (err != null) {
            error = err
            return false
        }
        error = null
        onPaired()
        return true
    }

    val permissionLauncher = rememberLauncherForActivityResult(ActivityResultContracts.RequestPermission()) { ok ->
        granted = ok
        if (ok) {
            vm.cameraDenials = 0
            notice = null
            mode = PairMode.Scan
        } else {
            val denials = vm.cameraDenials + 1
            vm.cameraDenials = denials
            val permanentlyDenied = !activity.shouldShowRequestPermissionRationale(Manifest.permission.CAMERA)
            if (denials >= 2 || permanentlyDenied) {
                // Repeated denial → fall back to manual entry.
                notice = "Quyền camera đã bị từ chối nên chuyển sang nhập token thủ công. " +
                    "Nếu đổi ý, bấm \"Mở cài đặt quyền\" để bật camera."
                mode = PairMode.Manual
            } else {
                notice = "Cần quyền camera để quét QR. Bạn có thể thử lại hoặc nhập token thủ công."
            }
        }
    }

    fun startScan() {
        error = null
        if (cameraGranted(ctx)) {
            granted = true
            mode = PairMode.Scan
        } else {
            permissionLauncher.launch(Manifest.permission.CAMERA)
        }
    }

    Scaffold(
        topBar = {
            TopAppBar(
                title = { Text(if (canCancel) "Ghép cặp lại" else "Ghép cặp với server", fontWeight = FontWeight.Bold) },
                navigationIcon = {
                    when {
                        mode != PairMode.Choice -> IconButton(onClick = { mode = PairMode.Choice; error = null }) {
                            Icon(Icons.AutoMirrored.Filled.ArrowBack, "Quay lại")
                        }
                        canCancel -> IconButton(onClick = onCancel) { Icon(Icons.AutoMirrored.Filled.ArrowBack, "Huỷ") }
                    }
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
                .padding(horizontal = 24.dp, vertical = 8.dp),
            verticalArrangement = Arrangement.spacedBy(16.dp),
        ) {
            notice?.let { Banner(it, Warn) }

            when (mode) {
                PairMode.Choice -> {
                    Text(
                        "Mở trang quản trị WakePC trên máy tính rồi quét mã QR, hoặc dán chuỗi " +
                            "wakepc://pair… vào ô nhập tay.",
                        color = Muted,
                    )
                    BigChoice(
                        title = "Quét QR bằng camera",
                        subtitle = if (granted) "Đã có quyền camera" else "Sẽ hỏi quyền camera",
                        icon = { Icon(painterResource(R.drawable.ic_qr), null, tint = Accent, modifier = Modifier.size(28.dp)) },
                        onClick = ::startScan,
                    )
                    BigChoice(
                        title = "Nhập token thủ công",
                        subtitle = "Dán chuỗi ghép cặp từ trang quản trị",
                        icon = { Icon(Icons.Filled.Edit, null, tint = Accent, modifier = Modifier.size(28.dp)) },
                        onClick = { mode = PairMode.Manual; error = null },
                    )
                    if (!granted && vm.cameraDenials > 0) {
                        TextButton(onClick = { openAppSettings(ctx) }) { Text("Mở cài đặt quyền camera") }
                    }
                }

                PairMode.Scan -> {
                    Box(
                        Modifier
                            .fillMaxWidth()
                            .aspectRatio(1f)
                            .clip(RoundedCornerShape(20.dp))
                            .border(2.dp, Accent, RoundedCornerShape(20.dp)),
                    ) {
                        if (granted) {
                            QrScanner(
                                modifier = Modifier.fillMaxSize(),
                                onResult = { text ->
                                    if (text != lastBadScan) {
                                        if (!submit(text)) lastBadScan = text
                                    }
                                },
                                onError = { error = it },
                            )
                        }
                    }
                    Text("Đưa mã QR vào khung", color = Muted, modifier = Modifier.fillMaxWidth(), textAlign = TextAlign.Center)
                    OutlinedButton(onClick = { mode = PairMode.Manual; error = null }, modifier = Modifier.fillMaxWidth()) {
                        Text("Nhập token thủ công")
                    }
                }

                PairMode.Manual -> {
                    OutlinedTextField(
                        value = manualText,
                        onValueChange = { manualText = it; error = null },
                        label = { Text("Chuỗi ghép cặp") },
                        placeholder = { Text("wakepc://pair?v=1&kid=…") },
                        textStyle = MaterialTheme.typography.bodyMedium.copy(fontFamily = FontFamily.Monospace, fontSize = 13.sp),
                        minLines = 4,
                        keyboardOptions = KeyboardOptions(
                            keyboardType = KeyboardType.Uri, autoCorrectEnabled = false, imeAction = ImeAction.Done,
                        ),
                        modifier = Modifier.fillMaxWidth(),
                    )
                    Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                        OutlinedButton(onClick = {
                            val clip = ctx.getSystemService<ClipboardManager>()?.primaryClip
                            val text = clip?.takeIf { it.itemCount > 0 }?.getItemAt(0)?.coerceToText(ctx)?.toString()
                            if (text.isNullOrBlank()) error = "Clipboard trống" else manualText = text.trim()
                        }) { Text("Dán") }
                        Button(
                            onClick = { submit(manualText) },
                            enabled = manualText.isNotBlank(),
                            modifier = Modifier.weight(1f),
                        ) { Text("Lưu token") }
                    }

                    // Changed their mind about the camera?
                    Card(colors = CardDefaults.cardColors(containerColor = Panel)) {
                        Column(Modifier.padding(16.dp), verticalArrangement = Arrangement.spacedBy(8.dp)) {
                            Text("Muốn dùng camera?", fontWeight = FontWeight.SemiBold)
                            if (granted) {
                                Text("Quyền camera đã được cấp.", color = Muted)
                                Button(onClick = ::startScan) { Text("Quét QR") }
                            } else {
                                Text("Bật quyền Camera cho WakePC trong cài đặt hệ thống rồi quay lại.", color = Muted)
                                Row(horizontalArrangement = Arrangement.spacedBy(12.dp)) {
                                    OutlinedButton(onClick = { openAppSettings(ctx) }) { Text("Mở cài đặt quyền") }
                                    TextButton(onClick = ::startScan) { Text("Thử lại") }
                                }
                            }
                        }
                    }
                }
            }

            error?.let { Banner(it, Danger) }
        }
    }
}

@Composable
private fun BigChoice(title: String, subtitle: String, icon: @Composable () -> Unit, onClick: () -> Unit) {
    Card(
        onClick = onClick,
        colors = CardDefaults.cardColors(containerColor = Panel),
        modifier = Modifier.fillMaxWidth().border(1.dp, Line, RoundedCornerShape(12.dp)),
    ) {
        Row(Modifier.padding(20.dp), verticalAlignment = Alignment.CenterVertically) {
            icon()
            Spacer(Modifier.width(16.dp))
            Column {
                Text(title, style = MaterialTheme.typography.titleMedium)
                Text(subtitle, color = Muted, style = MaterialTheme.typography.bodySmall)
            }
        }
    }
}

@Composable
fun Banner(text: String, color: Color) {
    Row(
        Modifier
            .fillMaxWidth()
            .clip(RoundedCornerShape(12.dp))
            .border(1.dp, color.copy(alpha = .6f), RoundedCornerShape(12.dp))
            .padding(14.dp),
        verticalAlignment = Alignment.Top,
    ) {
        Icon(Icons.Filled.Warning, null, tint = color, modifier = Modifier.size(20.dp))
        Spacer(Modifier.width(10.dp))
        Text(text, color = color, style = MaterialTheme.typography.bodyMedium)
    }
    Spacer(Modifier.height(0.dp))
}
