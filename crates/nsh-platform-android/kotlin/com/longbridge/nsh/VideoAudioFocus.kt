package com.longbridge.nsh

import android.content.Context
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import java.util.function.Supplier

/** Reapplying volume or rate must neither start playback nor reclaim lost focus. */
internal class VideoAudioFocus(
    private val request: ((Int) -> Unit) -> Runnable?,
    private val applyPlayback: Runnable,
    private val notifyPause: Runnable,
    private val notifyInterrupted: (Boolean) -> Unit = {},
) {
    constructor(context: Context, attributes: Supplier<AudioAttributes>, applyPlayback: Runnable,
                notifyPause: Runnable, notifyInterrupted: java.util.function.Consumer<Boolean>) :
        this({ onChange ->
            val manager = context.getSystemService(AudioManager::class.java)
            val next = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN_TRANSIENT)
                .setAudioAttributes(attributes.get())
                .setWillPauseWhenDucked(true)
                .setOnAudioFocusChangeListener { onChange(it) }
                .build()
            if (manager != null && manager.requestAudioFocus(next) == AudioManager.AUDIOFOCUS_REQUEST_GRANTED) {
                Runnable { manager.abandonAudioFocusRequest(next) }
            } else null
        }, applyPlayback, notifyPause, notifyInterrupted::accept)

    private enum class State { IDLE, PLAYING, INTERRUPTED, WAIT_FOR_PAUSE }
    private var state = State.IDLE
    private var abandon: Runnable? = null
    private var generation = 0L

    fun pausePlaying(userPaused: Boolean, pause: Runnable) {
        pause.run()
        // The focus callback reports interruptions itself. For a user pause, sample
        // the stopped clock now because VideoBox cancels its next progress tick.
        if (userPaused) notifyInterrupted(false)
    }

    fun canPlay(exclusive: Boolean, paused: Boolean): Boolean {
        if (paused || !exclusive) {
            val interrupted = state == State.INTERRUPTED
            release()
            if (interrupted) notifyInterrupted(false)
            return !paused
        }
        if (state != State.IDLE) return state == State.PLAYING
        val current = ++generation
        abandon = request { change ->
            // A previous request can still have a callback queued on the UI thread.
            if (current == generation && abandon != null) {
                when (change) {
                    AudioManager.AUDIOFOCUS_GAIN -> state = State.PLAYING
                    AudioManager.AUDIOFOCUS_LOSS -> {
                        release()
                        state = State.WAIT_FOR_PAUSE
                    }
                    else -> state = State.INTERRUPTED
                }
                // Applying playback may synchronously notify JS, which can
                // replace or destroy the source and release this generation.
                val appliedGeneration = generation
                applyPlayback.run()
                if (generation == appliedGeneration) {
                    if (state == State.WAIT_FOR_PAUSE) notifyPause.run()
                    else notifyInterrupted(state == State.INTERRUPTED)
                }
            }
        }
        if (abandon == null) {
            state = State.WAIT_FOR_PAUSE
            notifyPause.run()
            return false
        }
        state = State.PLAYING
        return true
    }

    /** A new explicit play can retry a denied/permanently lost request.
     * A transient loss must wait for its own gain, not request again. */
    fun retryAfterExplicitPlay() {
        if (state == State.WAIT_FOR_PAUSE) release()
    }

    fun blocksProgress(): Boolean =
        state == State.INTERRUPTED || state == State.WAIT_FOR_PAUSE

    fun release() {
        generation++
        state = State.IDLE
        val previous = abandon
        abandon = null
        previous?.run()
    }
}
