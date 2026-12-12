package com.longbridge.nsh

import android.app.Activity
import android.app.PictureInPictureParams
import android.content.pm.ActivityInfo
import android.content.res.Configuration
import android.graphics.Rect
import android.os.Build
import android.provider.Settings
import android.util.Rational
import android.view.Surface
import android.view.SurfaceView
import android.view.TextureView
import android.view.View
import android.view.ViewGroup
import java.util.Collections
import kotlin.math.abs

/** Activity-level PiP bridge, independent of the active video decoder. */
class PipComponent(
    private val activity: Activity,
    private val nshView: NshView,
    private val context: NshComponentContext,
) : NshComponent {
    private val view = View(activity).apply { visibility = View.GONE }
    private var previousRequestedOrientation = ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
    private var previousAutoRotationEnabled = true
    private var previousDisplayRotation = Surface.ROTATION_0
    private var previousDisplayOrientation = Configuration.ORIENTATION_PORTRAIT
    private var orientationCaptured = false
    private var previousWindowBrightness: Float? = null

    override fun view(): View = view

    override fun setProp(name: String, value: Any?) = Unit

    override fun command(name: String, args: Any?) {
        if (name == "landscape") {
            try {
                if (!orientationCaptured) {
                    previousRequestedOrientation = activity.requestedOrientation
                    previousAutoRotationEnabled = try {
                        Settings.System.getInt(
                            activity.contentResolver,
                            Settings.System.ACCELEROMETER_ROTATION,
                            1,
                        ) == 1
                    } catch (_: RuntimeException) {
                        true
                    }
                    previousDisplayRotation = activity.windowManager.defaultDisplay.rotation
                    previousDisplayOrientation = activity.resources.configuration.orientation
                    orientationCaptured = true
                }
                activity.requestedOrientation = ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE
            } catch (_: RuntimeException) {
                emitError("系统未允许切换到横屏")
            }
            return
        }
        if (name == "restoreOrientation") {
            restoreOrientation()
            return
        }
        if (name == "adjustBrightness") {
            adjustBrightness(args)
            return
        }
        if (name == "readBrightness") {
            readBrightness()
            return
        }
        if (name == "setBrightness") {
            setBrightness(args)
            return
        }
        if (name == "restoreBrightness") {
            restoreBrightness()
            return
        }
        if (name != "enter") return
        notifyTransition(true)
        try {
            val sourceRect = findVideoRect(activity.window.decorView)
            val builder = PictureInPictureParams.Builder()
                .setAspectRatio(aspectRatio(sourceRect))
            if (sourceRect != null) builder.setSourceRectHint(sourceRect)
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.S) builder.setSeamlessResizeEnabled(true)
            if (!activity.enterPictureInPictureMode(builder.build())) {
                notifyTransition(false)
                emitError("此设备未能进入画中画模式")
            }
        } catch (_: RuntimeException) {
            notifyTransition(false)
            emitError("无法进入画中画模式")
        }
    }

    private fun notifyTransition(transitioning: Boolean) {
        nshView.send(
            "pictureInPictureTransitionChanged",
            Collections.singletonMap("transitioning", transitioning),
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
                        bestRect = visibleRect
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

    private fun aspectRatio(sourceRect: Rect?): Rational {
        if (sourceRect == null || sourceRect.width() <= 0 || sourceRect.height() <= 0) {
            return Rational(16, 9)
        }
        val ratio = sourceRect.width().toDouble() / sourceRect.height()
        return when {
            ratio < 1.0 / 2.39 -> Rational(100, 239)
            ratio > 2.39 -> Rational(239, 100)
            else -> Rational(sourceRect.width(), sourceRect.height())
        }
    }

    fun restoreOrientation() {
        restoreBrightness()
        if (!orientationCaptured) return
        try {
            activity.requestedOrientation = when {
                previousRequestedOrientation != ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED ->
                    previousRequestedOrientation
                previousAutoRotationEnabled -> ActivityInfo.SCREEN_ORIENTATION_UNSPECIFIED
                else -> orientationForPreviousDisplay()
            }
        } catch (_: RuntimeException) {
            emitError("无法恢复进入全屏前的屏幕方向")
        } finally {
            orientationCaptured = false
        }
    }

    private fun orientationForPreviousDisplay(): Int {
        val reversed = previousDisplayRotation == Surface.ROTATION_180 ||
            previousDisplayRotation == Surface.ROTATION_270
        return when (previousDisplayOrientation) {
            Configuration.ORIENTATION_LANDSCAPE -> if (reversed) {
                ActivityInfo.SCREEN_ORIENTATION_REVERSE_LANDSCAPE
            } else {
                ActivityInfo.SCREEN_ORIENTATION_LANDSCAPE
            }
            else -> if (reversed) {
                ActivityInfo.SCREEN_ORIENTATION_REVERSE_PORTRAIT
            } else {
                ActivityInfo.SCREEN_ORIENTATION_PORTRAIT
            }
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
            val value = effectiveBrightness() ?: return@runOnUiThread
            context.emit("brightness", Collections.singletonMap("value", value))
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
                emitBrightnessError("无法读取当前窗口亮度或系统亮度设置")
                null
            }
    } catch (_: RuntimeException) {
        emitBrightnessError("无法读取当前窗口亮度或系统亮度设置")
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
                context.emit("brightness", Collections.singletonMap("value", current))
                return
            }
            if (previousWindowBrightness == null) {
                previousWindowBrightness = attributes.screenBrightness
            }
            attributes.screenBrightness = value
            window.attributes = attributes
            context.emit("brightness", Collections.singletonMap("value", value))
        } catch (_: RuntimeException) {
            emitBrightnessError("无法设置播放窗口亮度")
        }
    }

    fun restoreBrightness() {
        activity.runOnUiThread {
            val previous = previousWindowBrightness ?: return@runOnUiThread
            try {
                val attributes = activity.window.attributes
                attributes.screenBrightness = previous
                activity.window.attributes = attributes
            } catch (_: RuntimeException) {
                emitError("无法恢复播放前的窗口亮度")
            } finally {
                previousWindowBrightness = null
            }
        }
    }

    private fun systemBrightness(): Float? = try {
        Settings.System.getInt(activity.contentResolver, Settings.System.SCREEN_BRIGHTNESS, -1)
            .takeIf { it in 0..255 }
            ?.div(255f)
    } catch (_: RuntimeException) {
        null
    }

    private fun emitError(message: String) {
        context.emit("error", Collections.singletonMap("message", message))
    }

    private fun emitBrightnessError(message: String) {
        context.emit("brightnessError", Collections.singletonMap("message", message))
    }
}
