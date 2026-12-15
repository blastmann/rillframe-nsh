package com.longbridge.nsh

import android.media.session.MediaSession
import android.media.session.PlaybackState
import android.view.KeyEvent

/** Both engines route Android controls through the same player command vocabulary. */
internal class PlaybackTransport(
    private val send: (String) -> Unit,
    private val seek: (Double) -> Unit,
) : MediaSession.Callback() {
    override fun onPlay() = send("play")
    override fun onPause() = send("pause")
    override fun onStop() = send("stop")
    override fun onSkipToNext() = send("next")
    override fun onSkipToPrevious() = send("previous")
    override fun onFastForward() = send("fast-forward")
    override fun onRewind() = send("rewind")
    override fun onSeekTo(positionMs: Long) {
        if (positionMs >= 0) seek(positionMs / 1000.0)
    }

    companion object {
        val actions = PlaybackState.ACTION_PLAY or PlaybackState.ACTION_PAUSE or
            PlaybackState.ACTION_PLAY_PAUSE or PlaybackState.ACTION_STOP or
            PlaybackState.ACTION_SKIP_TO_NEXT or PlaybackState.ACTION_SKIP_TO_PREVIOUS
        val seekActions = PlaybackState.ACTION_FAST_FORWARD or PlaybackState.ACTION_REWIND or
            PlaybackState.ACTION_SEEK_TO

        fun dispatchKey(event: KeyEvent, send: (String) -> Unit): Boolean {
            val command = when (event.keyCode) {
                KeyEvent.KEYCODE_MEDIA_PAUSE -> "pause"
                KeyEvent.KEYCODE_MEDIA_PLAY -> "play"
                KeyEvent.KEYCODE_MEDIA_PLAY_PAUSE -> "toggle"
                KeyEvent.KEYCODE_MEDIA_FAST_FORWARD -> "fast-forward"
                KeyEvent.KEYCODE_MEDIA_REWIND -> "rewind"
                KeyEvent.KEYCODE_MEDIA_NEXT -> "next"
                KeyEvent.KEYCODE_MEDIA_PREVIOUS -> "previous"
                KeyEvent.KEYCODE_MEDIA_STOP -> "stop"
                else -> return false
            }
            if (event.action == KeyEvent.ACTION_UP) return true
            if (event.action != KeyEvent.ACTION_DOWN) return false
            if (event.repeatCount == 0) send(command)
            return true
        }
    }
}
