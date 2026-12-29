package com.longbridge.nsh

import android.content.Context
import android.graphics.Color
import android.view.View

/** Empty surface that asks the shared player state machine to select its system fallback. */
class MpvUnavailableComponent(
    androidContext: Context,
    componentContext: NshComponentContext,
) : NshComponent {
    private val view = View(androidContext).apply { setBackgroundColor(Color.BLACK) }

    init {
        view.post {
            componentContext.emit(
                "error",
                mapOf("message" to "MPV runtime could not be initialized"),
            )
        }
    }

    override fun view(): View = view

    override fun setProp(name: String, value: Any?) = Unit

    override fun destroy() = Unit
}
