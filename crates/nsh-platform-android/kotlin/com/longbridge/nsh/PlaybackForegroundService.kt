package com.longbridge.nsh

import android.app.Notification
import android.app.NotificationChannel
import android.app.NotificationManager
import android.app.PendingIntent
import android.app.Service
import android.content.Intent
import android.content.pm.ServiceInfo
import android.media.session.MediaController
import android.media.session.MediaSession
import android.media.session.PlaybackState
import android.os.Build
import android.os.IBinder

/** Keeps active music playback and its system controls available in the background. */
class PlaybackForegroundService : Service() {
    private var title = "Rillframe"
    private var paused = false
    private var foreground = false
    private var sessionToken: MediaSession.Token? = null

    override fun onCreate() {
        super.onCreate()
        createNotificationChannel()
    }

    override fun onStartCommand(intent: Intent?, flags: Int, startId: Int): Int {
        if (intent == null) {
            stopSelfResult(startId)
            return START_NOT_STICKY
        }

        val action = intent.action
        if (action == ACTION_STOP) {
            stopForeground(STOP_FOREGROUND_REMOVE)
            foreground = false
            stopSelfResult(startId)
            return START_NOT_STICKY
        }
        if (action == ACTION_PLAY_PAUSE || action == ACTION_PREVIOUS || action == ACTION_NEXT) {
            dispatch(action)
            return START_NOT_STICKY
        }

        val nextTitle = intent.getStringExtra(EXTRA_TITLE)
        if (nextTitle != null && nextTitle.trim().isNotEmpty()) title = nextTitle
        paused = intent.getBooleanExtra(EXTRA_PAUSED, paused)
        readSessionToken(intent)?.let { sessionToken = it }

        val notification = buildNotification()
        if (!foreground) {
            startForegroundCompat(notification)
            foreground = true
        } else {
            getSystemService(NotificationManager::class.java)?.notify(NOTIFICATION_ID, notification)
        }
        return START_NOT_STICKY
    }

    override fun onDestroy() {
        if (foreground) stopForeground(STOP_FOREGROUND_REMOVE)
        foreground = false
        super.onDestroy()
    }

    override fun onBind(intent: Intent?): IBinder? = null

    @Suppress("DEPRECATION")
    private fun readSessionToken(intent: Intent): MediaSession.Token? {
        return if (Build.VERSION.SDK_INT >= 33) {
            intent.getParcelableExtra(EXTRA_SESSION_TOKEN, MediaSession.Token::class.java)
        } else {
            intent.getParcelableExtra(EXTRA_SESSION_TOKEN)
        }
    }

    private fun startForegroundCompat(notification: Notification) {
        if (Build.VERSION.SDK_INT >= 29) {
            startForeground(
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_MEDIA_PLAYBACK,
            )
        } else {
            startForeground(NOTIFICATION_ID, notification)
        }
    }

    private fun createNotificationChannel() {
        if (Build.VERSION.SDK_INT < 26) return
        val channel = NotificationChannel(CHANNEL_ID, "媒体播放", NotificationManager.IMPORTANCE_LOW)
        channel.description = "显示正在播放的音乐和系统播放控制"
        getSystemService(NotificationManager::class.java)?.createNotificationChannel(channel)
    }

    private fun buildNotification(): Notification {
        val builder = if (Build.VERSION.SDK_INT >= 26) {
            Notification.Builder(this, CHANNEL_ID)
        } else {
            Notification.Builder(this)
        }
        builder.setSmallIcon(android.R.drawable.stat_sys_headset)
            .setContentTitle(title)
            .setContentText(if (paused) "已暂停" else "正在播放")
            .setCategory(Notification.CATEGORY_TRANSPORT)
            .setVisibility(Notification.VISIBILITY_PRIVATE)
            .setOnlyAlertOnce(true)
            .setOngoing(true)
            .addAction(
                android.R.drawable.ic_media_previous,
                "上一首",
                actionPendingIntent(ACTION_PREVIOUS, 1),
            )
            .addAction(
                if (paused) android.R.drawable.ic_media_play else android.R.drawable.ic_media_pause,
                if (paused) "播放" else "暂停",
                actionPendingIntent(ACTION_PLAY_PAUSE, 2),
            )
            .addAction(
                android.R.drawable.ic_media_next,
                "下一首",
                actionPendingIntent(ACTION_NEXT, 3),
            )

        val token = sessionToken
        if (Build.VERSION.SDK_INT >= 24 && token != null) {
            builder.setStyle(
                Notification.MediaStyle()
                    .setMediaSession(token)
                    .setShowActionsInCompactView(0, 1, 2),
            )
        }
        appPendingIntent()?.let { builder.setContentIntent(it) }
        return builder.build()
    }

    private fun actionPendingIntent(action: String, requestCode: Int): PendingIntent {
        val intent = Intent(this, PlaybackForegroundService::class.java).setAction(action)
        var flags = PendingIntent.FLAG_UPDATE_CURRENT
        if (Build.VERSION.SDK_INT >= 23) flags = flags or PendingIntent.FLAG_IMMUTABLE
        return PendingIntent.getService(this, requestCode, intent, flags)
    }

    private fun appPendingIntent(): PendingIntent? {
        val intent = packageManager.getLaunchIntentForPackage(packageName) ?: return null
        intent.addFlags(Intent.FLAG_ACTIVITY_SINGLE_TOP or Intent.FLAG_ACTIVITY_CLEAR_TOP)
        var flags = PendingIntent.FLAG_UPDATE_CURRENT
        if (Build.VERSION.SDK_INT >= 23) flags = flags or PendingIntent.FLAG_IMMUTABLE
        return PendingIntent.getActivity(this, 0, intent, flags)
    }

    private fun dispatch(action: String) {
        val token = sessionToken ?: return
        try {
            val controller = MediaController(this, token)
            val controls = controller.transportControls
            when (action) {
                ACTION_PREVIOUS -> controls.skipToPrevious()
                ACTION_NEXT -> controls.skipToNext()
                else -> {
                    if (controller.playbackState?.state == PlaybackState.STATE_PLAYING) controls.pause()
                    else controls.play()
                }
            }
        } catch (_: RuntimeException) {
            // The component may have stopped between the notification tap and dispatch.
        }
    }

    companion object {
        const val ACTION_START = "com.longbridge.nsh.playback.START"
        const val ACTION_UPDATE = "com.longbridge.nsh.playback.UPDATE"
        const val ACTION_STOP = "com.longbridge.nsh.playback.STOP"
        const val EXTRA_TITLE = "title"
        const val EXTRA_PAUSED = "paused"
        const val EXTRA_SESSION_TOKEN = "session_token"
        private const val ACTION_PLAY_PAUSE = "com.longbridge.nsh.playback.PLAY_PAUSE"
        private const val ACTION_PREVIOUS = "com.longbridge.nsh.playback.PREVIOUS"
        private const val ACTION_NEXT = "com.longbridge.nsh.playback.NEXT"
        private const val CHANNEL_ID = "streamyfin_playback"
        private const val NOTIFICATION_ID = 74
    }
}
