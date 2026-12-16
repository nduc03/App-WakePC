package com.wakepc.client.ui

import androidx.activity.compose.BackHandler
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.fragment.app.FragmentActivity
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.compose.LifecycleEventEffect
import androidx.lifecycle.compose.collectAsStateWithLifecycle
import androidx.lifecycle.viewmodel.compose.viewModel

enum class Screen { Home, Settings, Pairing }

@Composable
fun AppRoot(activity: FragmentActivity, vm: WakeViewModel = viewModel()) {
    val state by vm.state.collectAsStateWithLifecycle()
    var screen by rememberSaveable { mutableStateOf(Screen.Home) }

    // Keep active wake connections alive across app pause/resume and refresh
    // rate-limit + target online status whenever the app returns to foreground.
    LifecycleEventEffect(Lifecycle.Event.ON_START) { vm.onAppStart() }
    LifecycleEventEffect(Lifecycle.Event.ON_STOP) { vm.onAppStop() }

    // Not paired (first launch, or the key was wiped) → pairing screen.
    val current = if (state.paired == null) Screen.Pairing else screen

    when (current) {
        Screen.Pairing -> {
            val canCancel = state.paired != null
            if (canCancel) BackHandler { screen = Screen.Settings }
            PairingScreen(
                vm = vm,
                activity = activity,
                canCancel = canCancel,
                onPaired = {
                    screen = if (vm.state.value.baseUrl.isBlank()) Screen.Settings else Screen.Home
                },
                onCancel = { screen = Screen.Settings },
            )
        }

        Screen.Home -> HomeScreen(
            state = state,
            vm = vm,
            activity = activity,
            onOpenSettings = { screen = Screen.Settings },
            onRepair = { screen = Screen.Pairing },
        )

        Screen.Settings -> SettingsScreen(
            state = state,
            vm = vm,
            activity = activity,
            onBack = { screen = Screen.Home },
            onResetToken = { screen = Screen.Pairing },
        )
    }
}
