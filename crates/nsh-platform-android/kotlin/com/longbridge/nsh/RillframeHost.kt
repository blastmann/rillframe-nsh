package com.longbridge.nsh

import android.app.Activity
import android.util.Log
import android.view.KeyEvent

/** Install once per retained NSH view. The factories use its movable context. */
internal object RillframeHost {
    @JvmStatic
    fun install(view: NshView) {
        val app = view.context.applicationContext
        // Generic NSH test hosts do not link the application's optional exports.
        try {
            Native.sessionStoreInit(app)
        } catch (_: UnsatisfiedLinkError) {
            Log.w("Rillframe", "Credential bridge unavailable in this host")
        }
        try {
            Native.downloadServiceInit(app)
        } catch (_: UnsatisfiedLinkError) {
            Log.w("Rillframe", "Download bridge unavailable in this host")
        }
        view.registerComponent("streamyfin.mpv") { MpvComponentFactory.create(it.context, it) }
        view.registerComponent("streamyfin.pip") { PipComponent(view, it) }
        view.registerComponent("streamyfin.media-session") { SystemVideoSession(it) }
    }

    @JvmStatic
    fun dispatchPlaybackKey(activity: Activity, event: KeyEvent): Boolean =
        MpvComponent.dispatchPlaybackKey(activity, event) ||
            SystemVideoSession.dispatchPlaybackKey(activity, event)
}
