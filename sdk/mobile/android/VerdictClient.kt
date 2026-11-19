package com.verdict.sdk

import android.content.Context
import android.os.Build
import android.provider.Settings

data class VerdictSignals(
    val platform: String = "android",
    val persistentId: String,
    val osPlatform: String = "Android ${Build.VERSION.RELEASE}",
    val hardwareConcurrency: Int = Runtime.getRuntime().availableProcessors(),
    val emulatorDetected: Boolean = Build.FINGERPRINT.contains("generic") || Build.MODEL.contains("Emulator")
)

object VerdictClient {
    fun collectDeviceSignals(context: Context): VerdictSignals {
        val androidId = Settings.Secure.getString(context.contentResolver, Settings.Secure.ANDROID_ID) ?: ""
        return VerdictSignals(persistentId = androidId)
    }
}
