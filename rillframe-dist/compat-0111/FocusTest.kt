package com.longbridge.nsh

import android.media.AudioManager

/** No OS audio requests. Drive the production focus state with a controlled request callback. */
fun main() {
    var granted = false
    var requests = 0
    var releases = 0
    var pauses = 0
    var callback: ((Int) -> Unit)? = null
    val transitions = mutableListOf<Boolean>()
    val interruptions = mutableListOf<Boolean>()
    lateinit var focus: VideoAudioFocus
    focus = VideoAudioFocus(
        request = { changed ->
            requests++
            callback = changed
            if (granted) Runnable { releases++ } else null
        },
        applyPlayback = Runnable { transitions.add(focus.canPlay(true, false)) },
        notifyPause = Runnable { pauses++ },
        notifyInterrupted = { interruptions.add(it) }
    )
    check(!focus.canPlay(true, false))
    check(!focus.canPlay(true, false) && requests == 1 && pauses == 1)
    check(!focus.canPlay(true, true))
    granted = true
    check(focus.canPlay(true, false))
    val first = checkNotNull(callback)
    first(AudioManager.AUDIOFOCUS_LOSS_TRANSIENT)
    check(!focus.canPlay(true, false) && requests == 2)
    first(AudioManager.AUDIOFOCUS_GAIN)
    check(transitions == listOf(false, true) && interruptions == listOf(true, false))
    first(AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK)
    check(!focus.canPlay(true, true) && releases == 1)
    first(AudioManager.AUDIOFOCUS_GAIN)
    check(transitions == listOf(false, true, false))
    check(focus.canPlay(true, false))
    val second = checkNotNull(callback)
    first(AudioManager.AUDIOFOCUS_LOSS)
    check(focus.canPlay(true, false) && requests == 3)
    second(AudioManager.AUDIOFOCUS_LOSS)
    check(pauses == 2 && releases == 2 && !focus.canPlay(true, false))
    focus.release()
    focus.release()
    second(AudioManager.AUDIOFOCUS_GAIN)
    check(releases == 2 && transitions == listOf(false, true, false, false))
    check(focus.canPlay(false, false) && requests == 3)
    println("VideoAudioFocus PASS: denial, transient loss, gain, duck, pause, stale callback, permanent loss, release")
}
