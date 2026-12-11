// AGP 9 compiles Kotlin itself ("built-in Kotlin"), so the kotlin-android
// plugin is only declared here to pin the Kotlin version used by AGP and the
// Compose compiler plugin to the same release.
plugins {
    alias(libs.plugins.android.application) apply false
    alias(libs.plugins.kotlin.android) apply false
    alias(libs.plugins.kotlin.compose) apply false
}
