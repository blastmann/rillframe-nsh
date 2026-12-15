package dev.rillframe.android.services

import com.longbridge.nsh.RillframeDownloadServiceBridge
import com.longbridge.nsh.DownloadServiceController
import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.job.JobInfo
import android.app.job.JobParameters
import android.app.job.JobScheduler
import android.app.job.JobService
import android.content.ComponentName
import android.content.Context
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.util.Log

/** Runs the durable Rust download queue as an Android 14+ user-initiated transfer. */
class DownloadJobService : JobService() {
    override fun onStartJob(params: JobParameters): Boolean {
        if (Build.VERSION.SDK_INT < 34) return false
        val generation: Long
        synchronized(LOCK) {
            activeService = this
            activeParameters = params
            rescheduleAfterFinish = false
            queueStopping = false
            generation = ++nextGeneration
            activeGeneration = generation
        }
        try {
            createNotificationChannel()
            setNotification(
                params,
                NOTIFICATION_ID,
                notification(1),
                JobService.JOB_END_NOTIFICATION_POLICY_DETACH,
            )
            RillframeDownloadServiceBridge.sessionStoreInit(applicationContext)
            RillframeDownloadServiceBridge.downloadServiceInit(applicationContext)
            RillframeDownloadServiceBridge.downloadJobStart(params.jobId, generation)
            return true
        } catch (error: UnsatisfiedLinkError) {
            return failToStart(params, error)
        } catch (error: RuntimeException) {
            return failToStart(params, error)
        }
    }

    override fun onStopJob(params: JobParameters): Boolean {
        val jobId = params.jobId
        val generation = synchronized(LOCK) {
            if (activeParameters !== params) {
                0L
            } else {
                activeService = null
                activeParameters = null
                rescheduleAfterFinish = false
                activeGeneration.also {
                    activeGeneration = 0L
                    queueStopping = true
                }
            }
        }
        if (generation != 0L) {
            try {
                RillframeDownloadServiceBridge.downloadJobStop(generation)
            } catch (error: UnsatisfiedLinkError) {
                Log.w(TAG, "UIDT stop arrived before the Rust library loaded")
            }
        }
        val retry = Build.VERSION.SDK_INT < 31 ||
            (params.stopReason != JobParameters.STOP_REASON_CANCELLED_BY_APP &&
                params.stopReason != JobParameters.STOP_REASON_USER)
        Log.i(TAG, "UIDT job $jobId stopped; retry=$retry")
        return retry
    }

    private fun failToStart(params: JobParameters, error: Throwable): Boolean {
        Log.e(TAG, "UIDT download worker could not start (${error.javaClass.simpleName})")
        synchronized(LOCK) {
            if (activeParameters === params) {
                activeService = null
                activeParameters = null
                rescheduleAfterFinish = false
                activeGeneration = 0L
                queueStopping = false
            }
        }
        return false
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val channel = NotificationChannel(
            CHANNEL_ID,
            "离线下载",
            NotificationManager.IMPORTANCE_LOW,
        ).apply {
            description = "显示正在进行的 Jellyfin 离线下载"
        }
        getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
    }

    private fun notification(count: Int): Notification {
        val text = if (count > 0) "正在下载 $count 个媒体项目" else "正在处理下载队列"
        return Notification.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_download)
            .setContentTitle("Rillframe 正在下载")
            .setContentText(text)
            .setCategory(Notification.CATEGORY_PROGRESS)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .build()
    }

    companion object {
        const val JOB_ID = 0x53464e
        private const val TAG = "StreamyfinDownload"
        private const val CHANNEL_ID = "offline_downloads"
        private const val NOTIFICATION_ID = 75
        private val LOCK = Any()
        private var activeService: DownloadJobService? = null
        private var activeParameters: JobParameters? = null
        private var rescheduleAfterFinish = false
        private var queueStopping = false
        private var nextGeneration = 0L
        private var activeGeneration = 0L

        @JvmStatic
        fun requestAnotherRun(newWork: Boolean): Boolean = synchronized(LOCK) {
            if (activeParameters == null) return@synchronized false
            if (newWork) rescheduleAfterFinish = true
            true
        }

        @JvmStatic
        fun isActive(): Boolean = synchronized(LOCK) {
            activeParameters != null || queueStopping
        }

        @JvmStatic
        fun finish(jobId: Int, generation: Long, reschedule: Boolean) {
            Handler(Looper.getMainLooper()).post {
                synchronized(LOCK) {
                    val params = activeParameters
                    val service = activeService
                    if (params == null || service == null || params.jobId != jobId ||
                        activeGeneration != generation
                    ) return@synchronized
                    val retry = reschedule || rescheduleAfterFinish
                    activeService = null
                    activeParameters = null
                    rescheduleAfterFinish = false
                    activeGeneration = 0L
                    queueStopping = false
                    try {
                        service.jobFinished(params, retry)
                    } catch (error: RuntimeException) {
                        Log.w(TAG, "UIDT job could not finish (${error.javaClass.simpleName})")
                    }
                }
            }
        }

        @JvmStatic
        fun updateNotification(count: Int) {
            Handler(Looper.getMainLooper()).post {
                synchronized(LOCK) {
                    val params = activeParameters ?: return@synchronized
                    val service = activeService ?: return@synchronized
                    try {
                        service.setNotification(
                            params,
                            NOTIFICATION_ID,
                            service.notification(count.coerceAtLeast(0)),
                            JobService.JOB_END_NOTIFICATION_POLICY_DETACH,
                        )
                    } catch (error: RuntimeException) {
                        Log.w(TAG, "UIDT notification could not update (${error.javaClass.simpleName})")
                    }
                }
            }
        }
    }
}

/** Schedules and controls the UIDT job; Java calls this only as the NSH host bridge. */
object DownloadJobScheduler {
    private const val LEGACY_DOWNLOAD_JOB = "com.longbridge.nsh.DownloadJobService"

    @JvmStatic
    fun scheduleUserInitiatedJob(context: Context?, newWork: Boolean): Int {
        if (Build.VERSION.SDK_INT < 34) return 0
        if (context == null) return -1
        DownloadServiceController.requestNotificationPermission(context)
        val scheduler = context.getSystemService(JobScheduler::class.java) ?: return -1
        if (DownloadJobService.requestAnotherRun(newWork)) return 1
        val component = ComponentName(context, DownloadJobService::class.java)
        val pending = scheduler.getPendingJob(DownloadJobService.JOB_ID)
        if (pending != null) {
            if (pending.service == component) return 1
            // Scheduling the same ID replaces a persisted job from older app builds.
            if (pending.service != ComponentName(context.packageName, LEGACY_DOWNLOAD_JOB)) return -1
        }
        val job = JobInfo.Builder(DownloadJobService.JOB_ID, component)
            .setUserInitiated(true)
            .setRequiredNetworkType(JobInfo.NETWORK_TYPE_ANY)
            .setPersisted(true)
            .build()
        return if (scheduler.schedule(job) == JobScheduler.RESULT_SUCCESS) 1 else -1
    }

    @JvmStatic
    fun finishUserInitiatedJob(jobId: Int, generation: Long, reschedule: Boolean) {
        DownloadJobService.finish(jobId, generation, reschedule)
    }

    @JvmStatic
    fun isUserInitiatedJobActive(): Boolean = DownloadJobService.isActive()

    @JvmStatic
    fun updateUserInitiatedNotification(count: Int) {
        DownloadJobService.updateNotification(count.coerceAtLeast(0))
    }

    @JvmStatic
    fun cancelUserInitiatedJob(context: Context?) {
        if (context == null || Build.VERSION.SDK_INT < 34) return
        context.getSystemService(JobScheduler::class.java)?.cancel(DownloadJobService.JOB_ID)
    }
}
