package com.longbridge.nsh

import android.content.Context

/** Converts missing or unloadable libmpv runtimes into a normal MPV error event. */
object MpvComponentFactory {
    @JvmStatic
    fun create(androidContext: Context, componentContext: NshComponentContext): NshComponent {
        return try {
            MpvComponent(androidContext, componentContext)
        } catch (_: LinkageError) {
            MpvUnavailableComponent(androidContext, componentContext)
        } catch (_: RuntimeException) {
            MpvUnavailableComponent(androidContext, componentContext)
        }
    }
}
