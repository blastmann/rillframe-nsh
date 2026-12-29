package com.longbridge.nsh

import android.content.Context

/** Preserves NSH Native's package-private JNI entry points for Rillframe's services. */
internal object RillframeDownloadServiceBridge {
    fun sessionStoreInit(context: Context) = Native.sessionStoreInit(context)
    fun downloadServiceInit(context: Context) = Native.downloadServiceInit(context)
    fun downloadServiceTimeout() = Native.downloadServiceTimeout()
    fun downloadJobStart(jobId: Int, generation: Long) = Native.downloadJobStart(jobId, generation)
    fun downloadJobStop(generation: Long) = Native.downloadJobStop(generation)
}
