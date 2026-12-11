package com.wakepc.client

import android.content.Context

/** Version info without enabling the BuildConfig feature. */
object BuildConfigInfo {
    fun versionName(ctx: Context): String = try {
        ctx.packageManager.getPackageInfo(ctx.packageName, 0).versionName ?: "?"
    } catch (e: Exception) {
        "?"
    }
}
