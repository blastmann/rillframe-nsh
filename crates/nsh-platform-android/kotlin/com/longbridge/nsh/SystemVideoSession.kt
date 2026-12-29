package com.longbridge.nsh

import android.app.Activity
import android.media.MediaMetadata
import android.media.session.MediaSession
import android.media.session.PlaybackState
import android.os.SystemClock
import android.util.Log
import android.view.KeyEvent
import android.view.View
import org.json.JSONException
import org.json.JSONObject

/** System video and page-scoped offline video controls. MPV audio owns its foreground service. */
class SystemVideoSession(
    private val context: NshComponentContext,
) : NshComponent {
    private val anchor = View(context.context)
    private var session: MediaSession? = null
    private var generation = 0L
    private var title = ""
    private var duration = -1L
    private var seekable = false

    override fun view(): View = anchor

    override fun setProp(name: String, value: Any?) {
        if (name != "sessionConfig") return
        if (value !is String) return release()
        try {
            val config = JSONObject(value)
            val next = config.getLong("sourceGeneration")
            if (!config.getBoolean("active") || next <= 0) return release()
            val offline = config.optBoolean("offlineVideo")
            if (generation != next && !offline) release()
            val paused = config.getBoolean("paused")
            val position = (config.getDouble("positionSeconds") * 1000).toLong().coerceAtLeast(0)
            val length = (config.getDouble("durationSeconds") * 1000).toLong().coerceAtLeast(0)
            val label = config.getString("title").filterNot(Char::isISOControl).take(200)
            val speed = if (paused) 0f else config.getDouble("speed").toFloat().coerceIn(0.25f, 4f)
            seekable = config.getBoolean("seekable") && length > 0
            val current = session ?: MediaSession(anchor.context.applicationContext,
                if (offline) "Rillframe Offline Video" else "Rillframe System Video").also { session = it }
            if (generation != next) bind(current, next)
            if (label != title || length != duration) {
                title = label
                duration = length
                current.setMetadata(MediaMetadata.Builder()
                    .putString(MediaMetadata.METADATA_KEY_TITLE, label)
                    .putLong(MediaMetadata.METADATA_KEY_DURATION, length)
                    .build())
            }
            val state = if (paused) PlaybackState.STATE_PAUSED else PlaybackState.STATE_PLAYING
            val actions = PlaybackTransport.actions or (if (seekable) PlaybackTransport.seekActions else 0L)
            current.setPlaybackState(PlaybackState.Builder()
                .setActions(actions)
                .setState(state, position, speed, SystemClock.elapsedRealtime())
                .build())
            if (!current.isActive) current.isActive = true
            owner = this
        } catch (error: JSONException) {
            release()
            Log.w("Rillframe", "Invalid system media session configuration")
        } catch (error: RuntimeException) {
            release()
            Log.w("Rillframe", "System media controls unavailable", error)
        }
    }

    private fun bind(current: MediaSession, next: Long) {
        generation = next
        current.setCallback(PlaybackTransport(
            { command -> if (session === current && generation == next) emit(command) },
            { seconds -> if (session === current && generation == next && seekable) emit("seek-to", seconds) },
        ))
    }

    private fun emit(command: String, seconds: Double? = null) {
        if (owner !== this || session == null) return
        if (!seekable && (command == "fast-forward" || command == "rewind")) return
        val event = mutableMapOf<String, Any>("sourceGeneration" to generation, "command" to command)
        if (seconds != null) event["positionSeconds"] = seconds
        context.emit("mediaCommand", event)
    }

    private fun release() {
        if (owner === this) owner = null
        val previous = session
        session = null
        generation = 0
        duration = -1
        title = ""
        previous?.release()
    }

    override fun destroy() = release()

    companion object {
        private var owner: SystemVideoSession? = null

        @JvmStatic
        fun dispatchPlaybackKey(activity: Activity, event: KeyEvent): Boolean {
            val player = owner ?: return false
            if (NshView.activity(player.anchor.context) !== activity || !activity.hasWindowFocus()) return false
            return PlaybackTransport.dispatchKey(event) { player.emit(it) }
        }
    }
}
