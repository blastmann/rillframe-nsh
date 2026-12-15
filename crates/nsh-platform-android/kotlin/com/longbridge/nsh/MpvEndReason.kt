package com.longbridge.nsh

internal enum class MpvEndAction { IGNORE, STOPPED, COMPLETED, FAILED }

// mpv-android delivers both callbacks synchronously on its event thread.
// The upstream JNI bridge without our extension provides no reason.
internal class MpvEndReason {
    private var next: Long? = null

    fun observe(property: String, value: Long) {
        if (property == "rillframe/end-file-reason") next = value
    }

    fun consume(expectedStop: Boolean, replacing: Boolean, active: Boolean, loaded: Boolean): MpvEndAction {
        val reason = next
        next = null
        return when {
            expectedStop -> MpvEndAction.STOPPED
            replacing || !active -> MpvEndAction.IGNORE
            reason == REDIRECT -> MpvEndAction.IGNORE
            loaded && (reason == EOF || reason == null) -> MpvEndAction.COMPLETED
            else -> MpvEndAction.FAILED
        }
    }

    private companion object {
        // mpv/client.h: mpv_end_file_reason
        const val EOF = 0L
        const val REDIRECT = 5L
    }
}
