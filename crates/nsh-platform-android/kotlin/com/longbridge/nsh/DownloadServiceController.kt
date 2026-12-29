package com.longbridge.nsh

import dev.rillframe.android.services.DownloadForegroundService
import dev.rillframe.android.services.DownloadJobScheduler
import android.app.Activity
import android.content.Context
import android.content.Intent
import android.content.pm.PackageManager
import android.os.Build
import android.util.Log
import java.lang.ref.WeakReference

/** Bridges the Rust download queue to Android's native transfer services. */
object DownloadServiceController {
    private const val TAG = "StreamyfinDownload"
    private const val PREFERENCES = "streamyfin.download-notifications"
    private const val ASKED_PERMISSION = "notification-permission-asked"
    private const val REQUEST_NOTIFICATIONS = 7341

    @Volatile
    private var foregroundActivity = WeakReference<Activity>(null)

    @JvmStatic
    fun attachActivity(activity: Activity) {
        foregroundActivity = WeakReference(activity)
    }

    @JvmStatic
    fun detachActivity(activity: Activity) {
        if (foregroundActivity.get() === activity) foregroundActivity.clear()
    }

    /** Starts or stops the pre-Android 14 foreground-service download fallback. */
    @JvmStatic
    fun setActiveDownloads(context: Context?, count: Int): Boolean {
        if (context == null || count < 0) return false
        if (count > 0) requestNotificationPermission(context)
        val intent = Intent(context, DownloadForegroundService::class.java)
        if (count == 0) {
            context.stopService(intent)
            return true
        }
        intent.putExtra(DownloadForegroundService.EXTRA_ACTIVE_COUNT, count)
        return try {
            if (Build.VERSION.SDK_INT >= 26) {
                context.startForegroundService(intent)
            } else {
                context.startService(intent)
            }
            true
        } catch (error: RuntimeException) {
            Log.w(TAG, "foreground download service could not start (${error.javaClass.simpleName})")
            false
        }
    }

    /** Schedules the durable Rust queue as an Android 14+ user-initiated transfer. */
    @JvmStatic
    fun scheduleUserInitiatedJob(context: Context?, newWork: Boolean): Int =
        DownloadJobScheduler.scheduleUserInitiatedJob(context, newWork)

    /** Completes the current UIDT job after Rust drains the persisted queue. */
    @JvmStatic
    fun finishUserInitiatedJob(jobId: Int, generation: Long, reschedule: Boolean) {
        DownloadJobScheduler.finishUserInitiatedJob(jobId, generation, reschedule)
    }

    /** Whether the UIDT job currently owns the active download queue. */
    @JvmStatic
    fun isUserInitiatedJobActive(): Boolean = DownloadJobScheduler.isUserInitiatedJobActive()

    /** Updates the active UIDT notification with the current worker count. */
    @JvmStatic
    fun updateUserInitiatedNotification(count: Int) {
        DownloadJobScheduler.updateUserInitiatedNotification(count.coerceAtLeast(0))
    }

    /** Cancels queued Android 14+ work when the user logs out or changes accounts. */
    @JvmStatic
    fun cancelUserInitiatedJob(context: Context?) {
        DownloadJobScheduler.cancelUserInitiatedJob(context)
    }

    /** Requests notification permission only while an Activity is available. */
    @JvmStatic
    fun requestNotificationPermission(context: Context?) {
        if (context == null || Build.VERSION.SDK_INT < 33 ||
            context.checkSelfPermission("android.permission.POST_NOTIFICATIONS") ==
            PackageManager.PERMISSION_GRANTED
        ) {
            return
        }
        val preferences = context.getSharedPreferences(PREFERENCES, Context.MODE_PRIVATE)
        if (preferences.getBoolean(ASKED_PERMISSION, false)) return
        val activity = foregroundActivity.get()
        if (activity == null || activity.isFinishing || activity.isDestroyed) return

        preferences.edit().putBoolean(ASKED_PERMISSION, true).apply()
        activity.runOnUiThread {
            if (!activity.isFinishing && !activity.isDestroyed) {
                activity.requestPermissions(
                    arrayOf("android.permission.POST_NOTIFICATIONS"),
                    REQUEST_NOTIFICATIONS,
                )
            }
        }
    }
}
