package com.longbridge.nsh

/** Keep the system request during a transient interruption, but never treat it as a grant. */
internal class PlaybackAudioFocus(
    private val request: () -> Boolean,
    private val abandon: () -> Unit,
) {
    private enum class State { NONE, HELD, INTERRUPTED, RESUME_ON_GAIN }
    private var state = State.NONE

    @Synchronized
    fun acquire(): Boolean {
        if (state == State.HELD) return true
        release()
        if (!request()) return false
        state = State.HELD
        return true
    }

    @Synchronized
    fun allowPauseCommand(paused: Boolean): Boolean {
        if (!paused) return acquire()
        if (state == State.RESUME_ON_GAIN) state = State.INTERRUPTED
        return true
    }

    /** Returns whether the player needs to pause now. */
    @Synchronized
    fun lose(permanent: Boolean, playing: Boolean): Boolean {
        if (state == State.NONE) return false
        if (permanent) {
            release()
        } else if (playing || state == State.RESUME_ON_GAIN) {
            state = State.RESUME_ON_GAIN
        } else {
            state = State.INTERRUPTED
        }
        return playing
    }

    /** Only a pause caused by this interruption can be undone automatically. */
    @Synchronized
    fun gain(): Boolean {
        val resume = state == State.RESUME_ON_GAIN
        if (state != State.NONE) state = State.HELD
        return resume
    }

    @Synchronized
    fun release() {
        if (state == State.NONE) return
        state = State.NONE
        abandon()
    }
}
