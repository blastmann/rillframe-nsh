package com.longbridge.nsh

import android.app.Activity
import android.app.PictureInPictureParams
import android.content.pm.ActivityInfo
import android.graphics.Rect
import android.os.Build
import android.provider.Settings
import android.util.Rational
import android.view.SurfaceView
import android.view.TextureView
import android.view.View
import android.view.ViewGroup
import java.util.Collections
import java.util.function.BiConsumer
import kotlin.math.abs

/** Kotlin implementation behind the thin Java NshComponent adapter. */
class AndroidPipController(
    private val activity: Activity,
    private val hostEventSink: BiConsumer<String, Map<String, Any>>,
    private val componentEventSink: BiConsumer<String, Map<String, Any>>,
) {
    private var previousRequestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
    private var orientationCaptured = false
    private var previousWindowBrightness: Float? = null

    fun command(name: String, args: Any?) {
        when (name) {
            "enter" -> enterPictureInPicture()
            "landscape" -> requestLandscape()
            "restoreOrientation" -> restoreOrientation()
            "adjustBrightness" -> adjustBrightness(args)
            "readBrightness" -> readBrightness()
            "setBrightness" -> setBrightness(args)
            "restoreBrightness" -> restoreBrightness()
        }
    }

    fun destroy() {
        restoreOrientation()
    }

    private fun enterPictureInPicture() {
        notifyTransition(true)
        try {
            val sourceRect = findVideoRect(activity.window.decorView)
            val builder = PictureInPictureParams.Builder()
                .setAspectRatio(aspectRatio(sourceRect))
            if (sourceRect != null) builder.setSourceRectHint(sourceRect)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) {
                builder.setSeamlessResizeEnabled(true)
            }
            if (!activity.enterPictureInPictureMode(builder.build())) {
                notifyTransition(false)
                emitError("此设备未能进入画中画模式")
            }
        } catch (_: RuntimeException) {
            notifyTransition(false)
            emitError("无法进入画中画模式")
        }
    }

    @Suppress("DEPRECATION")
    private fun requestLandscape() {
        try {
            if (!orientationCaptured) {
                previousRequestedOrientation = activity.requestedOrientation
                orientationCaptured = true
            }
            activity.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE
        } catch (_: RuntimeException) {
            emitError("系统未允许切换到横屏")
        }
    }

    private fun restoreOrientation() {
        restoreBrightness()
        if (!orientationCaptured) return
        try {
            activity.requestedOrientation = previousRequestedOrientation
        } catch (_: RuntimeException) {
            emitError("无法恢复进入全屏前的屏幕方向")
        } finally {
            orientationCaptured = false
        }
    }

    private fun adjustBrightness(args: Any?) {
        val values = args as? Map<*, *> ?: return
        val delta = (values["delta"] as? Number)?.toFloat() ?: return
        if (!delta.isFinite()) return
        activity.runOnUiThread {
            val current = effectiveBrightness() ?: return@runOnUiThread
            setWindowBrightness((current + delta).coerceIn(0f, 1f))
        }
    }

    private fun readBrightness() {
        activity.runOnUiThread {
            effectiveBrightness()?.let(::emitBrightness)
        }
    }

    private fun setBrightness(args: Any?) {
        val values = args as? Map<*, *> ?: return
        val value = (values["value"] as? Number)?.toFloat() ?: return
        if (!value.isFinite() || value !in 0f..1f) return
        activity.runOnUiThread { setWindowBrightness(value) }
    }

    private fun effectiveBrightness(): Float? = try {
        activity.window.attributes.screenBrightness
            .takeIf { it.isFinite() && it in 0f..1f }
            ?: systemBrightness()
            ?: run {
                emitBrightnessError("无法读取当前窗口或系统亮度")
                null
            }
    } catch (_: RuntimeException) {
        emitBrightnessError("无法读取当前窗口或系统亮度")
        null
    }

    private fun setWindowBrightness(value: Float) {
        try {
            val window = activity.window
            val attributes = window.attributes
            val current = attributes.screenBrightness
                .takeIf { it.isFinite() && it in 0f..1f }
                ?: systemBrightness()
            if (current != null && abs(current - value) < 0.001f) {
                emitBrightness(current)
                return
            }
            if (previousWindowBrightness == null) {
                previousWindowBrightness = attributes.screenBrightness
            }
            attributes.screenBrightness = value
            window.attributes = attributes
            emitBrightness(value)
        } catch (_: RuntimeException) {
            emitBrightnessError("无法设置播放窗口亮度")
        }
    }

    private fun restoreBrightness() {
        activity.runOnUiThread {
            val previous = previousWindowBrightness ?: return@runOnUiThread
            try {
                val attributes = activity.window.attributes
                attributes.screenBrightness = previous
                activity.window.attributes = attributes
            } catch (_: RuntimeException) {
                emitBrightnessError("无法恢复播放前的窗口亮度")
            } finally {
                previousWindowBrightness = null
            }
        }
    }

    private fun systemBrightness(): Float? = try {
        Settings.System.getInt(
            activity.contentResolver,
            Settings.System.SCREEN_BRIGHTNESS,
            -1,
        ).takeIf { it in 0..255 }?.div(255f)
    } catch (_: RuntimeException) {
        null
    }

    private fun emitBrightness(value: Float) {
        componentEventSink.accept(
            "brightness",
            Collections.singletonMap<String, Any>("value", value),
        )
    }

    private fun emitBrightnessError(message: String) {
        componentEventSink.accept(
            "brightnessError",
            Collections.singletonMap<String, Any>("message", message),
        )
    }

    private fun notifyTransition(transitioning: Boolean) {
        hostEventSink.accept(
            "pictureInPictureTransitionChanged",
            Collections.singletonMap<String, Any>("transitioning", transitioning),
        )
    }

    private fun findVideoRect(root: View): Rect? {
        var bestRect: Rect? = null
        var bestArea = 0L

        fun visit(candidate: View) {
            if ((candidate is SurfaceView || candidate is TextureView) && candidate.isShown) {
                val visibleRect = Rect()
                if (candidate.getGlobalVisibleRect(visibleRect)) {
                    val area = visibleRect.width().toLong() * visibleRect.height().toLong()
                    if (area > bestArea) {
                        bestRect = pictureRect(candidate, visibleRect)
                        bestArea = area
                    }
                }
            }
            if (candidate is ViewGroup) {
                for (index in 0 until candidate.childCount) visit(candidate.getChildAt(index))
            }
        }

        visit(root)
        return bestRect
    }

    // The video view fills the player, including black bars. Animate the
    // actual picture into PiP and use the same bounds for its window ratio.
    private fun pictureRect(view: View, bounds: Rect): Rect {
        val aspect = when (view) {
            is VideoDisplayAspect -> view.displayAspect()
            is TextureView -> {
                val picture = android.graphics.RectF(0f, 0f, view.width.toFloat(), view.height.toFloat())
                view.getTransform(null).mapRect(picture)
                picture.width().toDouble() / picture.height()
            }
            else -> null
        } ?: return bounds
        if (!aspect.isFinite() || aspect <= 0) return bounds
        val width = Math.round(bounds.height() * aspect).coerceIn(1L, bounds.width().toLong()).toInt()
        val height = Math.round(bounds.width() / aspect).coerceIn(1L, bounds.height().toLong()).toInt()
        val left = bounds.left + (bounds.width() - width) / 2
        val top = bounds.top + (bounds.height() - height) / 2
        return Rect(left, top, left + width, top + height)
    }

    private fun aspectRatio(sourceRect: Rect?): Rational {
        if (sourceRect == null || sourceRect.width() <= 0 || sourceRect.height() <= 0) {
            return Rational(16, 9)
        }
        val ratio = sourceRect.width().toDouble() / sourceRect.height().toDouble()
        return when {
            ratio < 1.0 / 2.39 -> Rational(100, 239)
            ratio > 2.39 -> Rational(239, 100)
            else -> Rational(sourceRect.width(), sourceRect.height())
        }
    }

    private fun emitError(message: String) {
        componentEventSink.accept(
            "error",
            Collections.singletonMap<String, Any>("message", message),
        )
    }
}

internal interface VideoDisplayAspect {
    fun displayAspect(): Double?
}
