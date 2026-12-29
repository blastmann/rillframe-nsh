package com.longbridge.nsh

import android.media.AudioManager

/** Host-side regression for the injected focus state machine (no real player or audio service). */
object VideoAudioFocusRegression {
    @JvmStatic fun main(args: Array<String>) {
        var grants = false
        var requests = 0
        var abandons = 0
        var applies = 0
        var permanent = 0
        val interruptions = mutableListOf<Boolean>()
        val callbacks = mutableListOf<(Int) -> Unit>()
        val focus = VideoAudioFocus(
            { callback ->
                requests++
                callbacks.add(callback)
                if (grants) Runnable { abandons++ } else null
            },
            Runnable { applies++ }, Runnable { permanent++ }, { interruptions.add(it) },
        )
        check(!focus.canPlay(true, false) && permanent == 1 && requests == 1)
        check(focus.blocksProgress())
        check(!focus.canPlay(true, false) && requests == 1) // no implicit retry
        grants = true
        focus.retryAfterExplicitPlay()
        check(focus.canPlay(true, false) && requests == 2 && !focus.blocksProgress())
        val first = callbacks.last()
        first(AudioManager.AUDIOFOCUS_LOSS_TRANSIENT)
        check(focus.blocksProgress() && interruptions.last())
        focus.retryAfterExplicitPlay()
        check(!focus.canPlay(true, false) && requests == 2) // still wait for gain
        first(AudioManager.AUDIOFOCUS_GAIN)
        check(focus.canPlay(true, false) && !focus.blocksProgress() && !interruptions.last())
        first(AudioManager.AUDIOFOCUS_LOSS)
        check(focus.blocksProgress() && permanent == 2 && abandons == 1)
        val beforeStale = applies
        first(AudioManager.AUDIOFOCUS_GAIN)
        check(applies == beforeStale && !focus.canPlay(true, false))
        focus.retryAfterExplicitPlay()
        check(focus.canPlay(true, false) && requests == 3)
        first(AudioManager.AUDIOFOCUS_LOSS)
        check(applies == beforeStale && !focus.blocksProgress())
        val second = callbacks.last()
        focus.release() // terminal, source change, or destruction
        second(AudioManager.AUDIOFOCUS_GAIN)
        check(applies == beforeStale && abandons == 2)
        check(focus.canPlay(false, false) && requests == 3) // mixed/default playback
        check(!focus.canPlay(true, true))

        // Reentrant source replacement while applying a focus callback
        // must suppress the obsolete notification, not notify the new view.
        lateinit var reentrant: VideoAudioFocus
        lateinit var callback: (Int) -> Unit
        var obsolete = 0
        reentrant = VideoAudioFocus(
            { onChange -> callback = onChange; Runnable {} },
            Runnable { reentrant.release() }, Runnable { obsolete++ }, { obsolete++ },
        )
        check(reentrant.canPlay(true, false))
        callback(AudioManager.AUDIOFOCUS_LOSS_TRANSIENT)
        check(obsolete == 0)
    }
}
