package com.longbridge.nsh

import dev.rillframe.android.services.PlaybackForegroundService
import dev.rillframe.android.services.PlaybackServiceObserver
import android.content.Context
import android.content.Intent
import android.media.AudioAttributes
import android.media.AudioFocusRequest
import android.media.AudioManager
import android.media.MediaCodecList
import android.media.MediaMetadata
import android.media.session.MediaSession
import android.media.session.PlaybackState
import android.os.Build
import android.os.Handler
import android.os.Looper
import android.os.SystemClock
import android.util.Log
import android.view.KeyEvent
import android.view.SurfaceHolder
import android.view.SurfaceView
import `is`.xyz.mpv.MPVLib
import java.net.URI

/** Android Native Shell player view backed by libmpv. */
class MpvComponent(
    androidContext: Context,
    private val context: NshComponentContext,
) : NshComponent, MPVLib.EventObserver, SurfaceHolder.Callback, PlaybackServiceObserver {
    private val appContext = androidContext.applicationContext
    private val view = object : SurfaceView(androidContext), VideoDisplayAspect {
        override fun displayAspect(): Double? {
            if (destroyed || !surfaceAttached || !loaded || audioOnly) return null
            val width = MPVLib.getPropertyInt("dwidth") ?: return null
            val height = MPVLib.getPropertyInt("dheight") ?: return null
            if (width <= 0 || height <= 0) return null
            val rotation = MPVLib.getPropertyInt("video-out-params/rotate") ?: 0
            return if (rotation % 180 != 0) height.toDouble() / width else width.toDouble() / height
        }
    }
    private val main = Handler(Looper.getMainLooper())
    private val audioManager = androidContext.getSystemService(Context.AUDIO_SERVICE) as AudioManager
    @Volatile private var audioFocusRequest: AudioFocusRequest? = null

    private fun requestFocus(): Boolean {
        lateinit var next: AudioFocusRequest
        next = AudioFocusRequest.Builder(AudioManager.AUDIOFOCUS_GAIN)
            .setAudioAttributes(
                AudioAttributes.Builder()
                    .setUsage(AudioAttributes.USAGE_MEDIA)
                    .setContentType(AudioAttributes.CONTENT_TYPE_MOVIE)
                    .build(),
            )
            .setOnAudioFocusChangeListener({ change ->
                // A queued callback from an abandoned request must not pause a new session.
                if (audioFocusRequest === next) onAudioFocusChange(change)
            }, main)
            .setWillPauseWhenDucked(true)
            .build()
        if (audioManager.requestAudioFocus(next) != AudioManager.AUDIOFOCUS_REQUEST_GRANTED) return false
        audioFocusRequest = next
        return true
    }

    private var mediaSession: MediaSession? = null
    private var pageOwnsSession = false

    @Volatile private var source: String? = null
    @Volatile private var startSeconds = 0.0
    private var pendingLoad = false
    private var surfaceAttached = false
    private val hasGoldfishAvc by lazy {
        try {
            MediaCodecList(MediaCodecList.REGULAR_CODECS).codecInfos.any {
                !it.isEncoder && it.name == "c2.goldfish.h264.decoder"
            }
        } catch (error: RuntimeException) {
            Log.w("Rillframe", "Cannot query AVC decoder list", error)
            false
        }
    }
    @Volatile private var loaded = false
    @Volatile private var expectedStop = false
    @Volatile private var replacingSource = false
    private val endReason = MpvEndReason()
    @Volatile private var destroyed = false
    @Volatile private var shutdownPending = false
    private var shutdownFinished = false
    private val focus = PlaybackAudioFocus(
        request = ::requestFocus,
        abandon = {
            val previous = audioFocusRequest
            audioFocusRequest = null
            if (previous != null) audioManager.abandonAudioFocusRequest(previous)
        },
    )
    private var audioOnly = false
    private var playbackServiceStarted = false
    private var playbackServiceFailureReported = false
    private var playbackServiceRequestId = 0L
    private var playbackServiceObserverId = 0L
    private var notifiedPlaybackTitle: String? = null
    private var notifiedPlaybackPaused: Boolean? = null
    private var mediaTitle = ""
    private var playbackPositionMs = 0L
    private var playbackDurationMs = 0L
    private var playbackSpeed = 1.0f
    private var playbackPaused = true

    private val progressTick = object : Runnable {
        override fun run() {
            if (!destroyed && loaded) {
                val position = MPVLib.getPropertyDouble("time-pos")
                val duration = MPVLib.getPropertyDouble("duration")
                if (position != null && duration != null && finite(position) && finite(duration)) {
                    context.emit("progress", eventMap("currentTime" to position, "duration" to duration))
                    playbackPositionMs = toMillis(position)
                    playbackDurationMs = toMillis(duration)
                    publishPlaybackState()
                }
                main.postDelayed(this, 1000)
            }
        }
    }

    private val finishDestroyTask = Runnable { finishDestroy() }

    init {
        view.isFocusable = true
        view.isFocusableInTouchMode = true
        view.holder.addCallback(this)

        // The JNI bridge owns one process-wide handle. A replay can mount
        // before the previous view's asynchronous stop timeout expires.
        check(Looper.myLooper() == Looper.getMainLooper())
        owner?.let { previous ->
            previous.destroy()
            previous.finishDestroy()
        }
        MPVLib.create(appContext)
        var ready = false
        try {
            try {
                configureMpv()
            } finally {
                // JNI destroy joins the event thread created by init, including
                // when a rejected option makes us fall back to Android video.
                MPVLib.init()
            }
            initializeSession()
            owner = this
            ready = true
        } finally {
            if (!ready) {
                destroyed = true
                view.holder.removeCallback(this)
                MPVLib.removeObserver(this)
                releaseMediaSession()
                MPVLib.destroy()
            }
        }
    }

    private fun configureMpv() {
        setOption("config", "no")
        setOption("vo", "gpu")
        setOption("hwdec", "auto-safe")
        setOption("force-window", "no")
        setOption("idle", "yes")
        setOption("input-default-bindings", "no")
        setOption("input-vo-keyboard", "no")
        setOption("save-position-on-quit", "no")
        setOption("sub-auto", "fuzzy")
    }

    private fun initializeSession() {
        MPVLib.addObserver(this)
        MPVLib.observeProperty("time-pos", MPVLib.Format.DOUBLE)
        MPVLib.observeProperty("duration", MPVLib.Format.DOUBLE)
        MPVLib.observeProperty("speed", MPVLib.Format.DOUBLE)
        MPVLib.observeProperty("pause", MPVLib.Format.FLAG)

        openMediaSession()
        playbackServiceObserverId = PlaybackForegroundService.registerObserver(this)
    }

    private fun openMediaSession() {
        if (pageOwnsSession || mediaSession != null) return
        val current = MediaSession(appContext, "Rillframe Playback")
        mediaSession = current
        current.setFlags(
            MediaSession.FLAG_HANDLES_MEDIA_BUTTONS or MediaSession.FLAG_HANDLES_TRANSPORT_CONTROLS,
        )
        current.setCallback(PlaybackTransport(
            { command -> if (mediaSession === current) emitMediaCommand(command) },
            { seconds ->
                if (mediaSession === current && seconds <= MAX_SEEK_SECONDS) emitMediaCommand("seek-to", seconds)
            },
        ), main)
    }

    // An inactive session can still own Android's media buttons during a paused handoff.
    private fun releaseMediaSession() {
        val previous = mediaSession
        mediaSession = null
        previous?.release()
    }

    private fun emitMediaCommand(command: String) {
        if (destroyed || source == null) return
        if (!loaded && command != "play" && command != "pause" && command != "toggle" && command != "stop") return
        context.emit("mediaCommand", eventMap("command" to command))
    }

    private fun emitMediaCommand(command: String, positionSeconds: Double) {
        if (destroyed || !loaded) return
        context.emit(
            "mediaCommand",
            eventMap("command" to command, "positionSeconds" to positionSeconds),
        )
    }

    override fun view(): android.view.View = view

    override fun setProp(name: String, value: Any?) {
        if (name == "pageOwnsSession") {
            pageOwnsSession = value == true
            if (pageOwnsSession) releaseMediaSession()
            return
        }
        if (name == "mediaType") {
            val nextMediaType = value as? String ?: ""
            val nextAudioOnly = nextMediaType.equals("audio", ignoreCase = true)
            if (nextAudioOnly == audioOnly) return
            audioOnly = nextAudioOnly
            if (loaded && audioOnly) syncPlaybackService(true) else if (!audioOnly) stopPlaybackService()
            return
        }
        if (name == "title") {
            val nextTitle = value as? String ?: ""
            val safeTitle = buildString {
                for (character in nextTitle) {
                    if (length >= 200) break
                    if (!Character.isISOControl(character)) append(character)
                }
            }
            mediaTitle = safeTitle.trim()
            updateMediaMetadata()
            return
        }
        if (name != "source") return

        // Receive the URL and its initial position together, even if the Surface
        // is already attached when the prop arrives.
        val resume = value as? Map<*, *>
        val next = if (resume == null) value as? String else resume["url"] as? String
        val start = if (resume == null) 0.0 else (resume["startSeconds"] as? Number)?.toDouble()
        if (start == null || !finite(start) || start !in 0.0..MAX_SEEK_SECONDS ||
            (resume != null && next.isNullOrEmpty())) {
            emitError("Invalid MPV resume source")
            return
        }
        if (next.isNullOrEmpty()) {
            stop()
            return
        }
        if (!isLocalPlaybackUrl(next)) {
            emitError("MPV rejected a non-local playback source")
            return
        }
        if (destroyed || next == source) return
        // Silence the previous source even if a new Surface is not available yet.
        // Only an accepted load event may start playback and claim focus again.
        MPVLib.command(arrayOf("set", "pause", "yes"))
        focus.release()
        clearPlaybackServiceFailure()
        synchronized(endReason) {
            replacingSource = replacingSource || (source != null && !pendingLoad)
            source = next
            startSeconds = start
            pendingLoad = true
            loaded = false
            expectedStop = false
        }
        loadPendingSource()
    }

    private fun updateMediaMetadata() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post { updateMediaMetadata() }
            return
        }
        if (destroyed || !loaded) return
        val title = mediaTitle.ifEmpty { "Rillframe" }
        val metadata = MediaMetadata.Builder()
            .putString(MediaMetadata.METADATA_KEY_TITLE, title)
            .putLong(MediaMetadata.METADATA_KEY_DURATION, playbackDurationMs)
            .build()
        mediaSession?.setMetadata(metadata)
        syncPlaybackService(false)
    }

    private fun publishPlaybackState() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post { publishPlaybackState() }
            return
        }
        if (destroyed || !loaded) return
        val actions = PlaybackTransport.actions or PlaybackTransport.seekActions
        val state = if (playbackPaused) PlaybackState.STATE_PAUSED else PlaybackState.STATE_PLAYING
        val speed = if (playbackPaused) 0.0f else playbackSpeed
        val playbackState = PlaybackState.Builder()
            .setActions(actions)
            .setState(state, playbackPositionMs, speed, SystemClock.elapsedRealtime())
            .build()
        mediaSession?.setPlaybackState(playbackState)
        syncPlaybackService(false)
    }

    private fun syncPlaybackService(force: Boolean) {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post { syncPlaybackService(force) }
            return
        }
        if (!audioOnly || source == null || destroyed) {
            stopPlaybackService()
            return
        }
        val session = mediaSession ?: return
        if (playbackServiceFailureReported && !force) return
        val title = mediaTitle.ifEmpty { "Rillframe" }
        if (!force && playbackServiceStarted && title == notifiedPlaybackTitle && playbackPaused == notifiedPlaybackPaused) {
            return
        }
        val requestId = ++playbackServiceRequestId

        val intent = Intent(appContext, PlaybackForegroundService::class.java)
            .setAction(
                if (playbackServiceStarted) PlaybackForegroundService.ACTION_UPDATE
                else PlaybackForegroundService.ACTION_START,
            )
            .putExtra(PlaybackForegroundService.EXTRA_TITLE, title)
            .putExtra(PlaybackForegroundService.EXTRA_PAUSED, playbackPaused)
            .putExtra(PlaybackForegroundService.EXTRA_SESSION_TOKEN, session.sessionToken)
            .putExtra(PlaybackForegroundService.EXTRA_OBSERVER_ID, playbackServiceObserverId)
            .putExtra(PlaybackForegroundService.EXTRA_REQUEST_ID, requestId)
        try {
            if (playbackServiceStarted) {
                appContext.startService(intent)
            } else if (Build.VERSION.SDK_INT >= 26) {
                appContext.startForegroundService(intent)
                playbackServiceStarted = true
            } else {
                appContext.startService(intent)
                playbackServiceStarted = true
            }
            notifiedPlaybackTitle = title
            notifiedPlaybackPaused = playbackPaused
        } catch (error: RuntimeException) {
            Log.w("StreamyfinPlayback", "Could not start Android background playback service (${error.javaClass.simpleName})")
            reportPlaybackServiceFailure(requestId)
        }
    }

    override fun onPlaybackServiceStarted(requestId: Long) {
        if (destroyed || requestId != playbackServiceRequestId) return
        playbackServiceStarted = true
        clearPlaybackServiceFailure()
    }

    override fun onPlaybackServiceStartFailed(requestId: Long) {
        if (destroyed || requestId != playbackServiceRequestId) return
        reportPlaybackServiceFailure(requestId)
    }

    private fun reportPlaybackServiceFailure(requestId: Long) {
        if (destroyed || requestId != playbackServiceRequestId) return
        playbackServiceStarted = false
        notifiedPlaybackTitle = null
        notifiedPlaybackPaused = null
        if (playbackServiceFailureReported) return
        playbackServiceFailureReported = true
        context.emit(
            "backgroundPlaybackError",
            eventMap("message" to "后台播放服务启动失败，当前播放仍可在前台继续。"),
        )
    }

    private fun clearPlaybackServiceFailure() {
        if (!playbackServiceFailureReported) return
        playbackServiceFailureReported = false
        context.emit("backgroundPlaybackError", eventMap("message" to ""))
    }

    private fun stopPlaybackService() {
        playbackServiceRequestId++
        if (playbackServiceStarted) {
            appContext.stopService(Intent(appContext, PlaybackForegroundService::class.java))
        }
        playbackServiceStarted = false
        notifiedPlaybackTitle = null
        notifiedPlaybackPaused = null
        clearPlaybackServiceFailure()
    }

    private fun clearMediaSession() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post { clearMediaSession() }
            return
        }
        val session = mediaSession ?: return
        session.setPlaybackState(
            PlaybackState.Builder()
                .setState(PlaybackState.STATE_NONE, PlaybackState.PLAYBACK_POSITION_UNKNOWN, 0.0f)
                .build(),
        )
        session.setMetadata(null)
        if (session.isActive) session.isActive = false
        playbackPositionMs = 0
        playbackDurationMs = 0
        playbackPaused = true
        playbackSpeed = 1.0f
    }

    private fun setOption(name: String, value: String) {
        if (MPVLib.setOptionString(name, value) < 0) {
            throw IllegalStateException("MPV option setup failed")
        }
    }

    private fun isLocalPlaybackUrl(value: String): Boolean {
        return try {
            val uri = URI.create(value)
            val scheme = uri.scheme
            val host = uri.host
            (scheme.equals("http", ignoreCase = true) || scheme.equals("https", ignoreCase = true)) &&
                (host == "127.0.0.1" || host.equals("localhost", ignoreCase = true) || host == "::1" || host == "[::1]")
        } catch (_: RuntimeException) {
            false
        }
    }

    // A Surface can be recreated while MPV is still opening or playing the same file.
    private fun loadPendingSource() {
        val currentSource = source ?: return
        if (destroyed || !surfaceAttached || !pendingLoad) return
        pendingLoad = false
        loaded = false
        expectedStop = false
        openMediaSession()
        clearMediaSession()
        syncPlaybackService(true)
        // A file-local start avoids presenting frame zero before the JS load
        // callback and never changes the next file's default start position.
        val command = if (startSeconds > 0.0) {
            arrayOf("loadfile", currentSource, "replace", "-1", "start=$startSeconds")
        } else {
            arrayOf("loadfile", currentSource, "replace")
        }
        MPVLib.command(command)
    }

    private fun stop() {
        if (destroyed) return
        // Serialize with the JNI callback. Never invoke MPV while holding the lock.
        val idle = synchronized(endReason) {
            if (expectedStop) return
            val noFile = source == null || (pendingLoad && !replacingSource)
            expectedStop = !noFile
            source = null
            pendingLoad = false
            replacingSource = false
            loaded = false
            noFile
        }
        main.removeCallbacks(progressTick)
        stopPlaybackService()
        focus.release()
        releaseMediaSession()
        // An idle player will not emit a second END_FILE after a load failure.
        if (idle) context.emit("stopped", emptyMap<String, Any>())
        else MPVLib.command(arrayOf("stop"))
    }

    private fun onAudioFocusChange(focusChange: Int) {
        if (destroyed) return
        if (focusChange == AudioManager.AUDIOFOCUS_GAIN) {
            if (focus.gain() && loaded) {
                MPVLib.command(arrayOf("set", "pause", "no"))
                playbackPaused = false
                publishPlaybackState()
                context.emit("audioFocus", eventMap("paused" to false))
            }
            return
        }
        if (focusChange == AudioManager.AUDIOFOCUS_LOSS ||
            focusChange == AudioManager.AUDIOFOCUS_LOSS_TRANSIENT ||
            focusChange == AudioManager.AUDIOFOCUS_LOSS_TRANSIENT_CAN_DUCK
        ) {
            val playing = loaded && MPVLib.getPropertyBoolean("pause") != true
            if (focus.lose(focusChange == AudioManager.AUDIOFOCUS_LOSS, playing)) {
                MPVLib.command(arrayOf("set", "pause", "yes"))
                playbackPaused = true
                publishPlaybackState()
                context.emit("audioFocus", eventMap("paused" to true))
            }
        }
    }

    override fun command(name: String?, args: Any?) {
        if (destroyed || name == null) return
        val values = args as? Map<*, *> ?: emptyMap<Any?, Any?>()
        try {
            when (name) {
                "seek" -> {
                    val seconds = number(values["seconds"])
                    require(finite(seconds) && seconds >= 0 && seconds <= MAX_SEEK_SECONDS)
                    MPVLib.command(arrayOf("seek", seconds.toString(), "absolute+exact"))
                }
                "pause" -> {
                    val paused = values["paused"] as? Boolean ?: throw IllegalArgumentException()
                    if (!loaded) return
                    if (!paused && !focus.acquire()) {
                        // Undo the optimistic UI change without triggering player fallback.
                        context.emit("audioFocus", eventMap("paused" to true, "denied" to true))
                        return
                    }
                    MPVLib.command(arrayOf("set", "pause", if (paused) "yes" else "no"))
                    if (paused) focus.release()
                    playbackPaused = paused
                    publishPlaybackState()
                }
                "speed" -> {
                    val speed = number(values["speed"])
                    require(finite(speed) && speed >= 0.25 && speed <= 4.0)
                    MPVLib.command(arrayOf("set", "speed", speed.toString()))
                    playbackSpeed = speed.toFloat()
                    publishPlaybackState()
                    context.emit("speed", eventMap("value" to speed))
                }
                "volume" -> {
                    val volume = number(values["volume"])
                    require(finite(volume) && volume >= 0 && volume <= 100)
                    MPVLib.command(arrayOf("set", "volume", volume.toString()))
                }
                "subtitle-position" -> {
                    val position = number(values["position"])
                    require(finite(position) && position in 0.0..100.0)
                    MPVLib.command(arrayOf("set", "sub-pos", position.toInt().toString()))
                }
                "subtitle-delay" -> {
                    val seconds = number(values["seconds"])
                    require(finite(seconds) && seconds >= -10 && seconds <= 10)
                    MPVLib.command(arrayOf("set", "sub-delay", seconds.toString()))
                }
                "subtitle-scale" -> {
                    val scale = number(values["scale"])
                    require(finite(scale) && scale >= 0.5 && scale <= 3.0)
                    MPVLib.command(arrayOf("set", "sub-scale", scale.toString()))
                }
                "video-zoom" -> {
                    val zoom = number(values["zoom"])
                    require(finite(zoom) && zoom >= -1.0 && zoom <= 1.0)
                    MPVLib.command(arrayOf("set", "video-zoom", zoom.toString()))
                }
                "select-audio-track" -> selectTrack("aid", values["id"])
                "select-subtitle-track" -> selectTrack("sid", values["id"])
                "disable-subtitles" -> {
                    MPVLib.command(arrayOf("set", "sid", "no"))
                    emitTracks()
                }
                "add-subtitle-file" -> {
                    val rawUrl = values["url"] as? String ?: throw IllegalArgumentException()
                    if (!isLocalSubtitleUrl(rawUrl)) throw IllegalArgumentException()
                    MPVLib.command(arrayOf("sub-add", rawUrl, "select"))
                    main.postDelayed({ if (!destroyed && owner === this) emitTracks() }, 300)
                }
                "stop" -> stop()
            }
        } catch (_: RuntimeException) {
            context.emit("controlError", eventMap("message" to "无法执行 MPV 播放控制"))
        }
    }

    private fun number(value: Any?): Double {
        return (value as? Number)?.toDouble() ?: throw IllegalArgumentException()
    }

    private fun isLocalSubtitleUrl(value: String): Boolean {
        return try {
            val uri = URI.create(value)
            uri.scheme.equals("http", ignoreCase = true) &&
                uri.host == "127.0.0.1" &&
                uri.port > 0 &&
                uri.rawUserInfo == null &&
                uri.rawQuery == null &&
                uri.rawFragment == null &&
                uri.rawPath != null &&
                uri.rawPath.startsWith("/")
        } catch (_: RuntimeException) {
            false
        }
    }

    private fun selectTrack(property: String, value: Any?) {
        val rawId = number(value)
        require(finite(rawId) && rawId > 0 && rawId <= Int.MAX_VALUE && rawId == Math.rint(rawId))
        MPVLib.command(arrayOf("set", property, rawId.toInt().toString()))
        emitTracks()
    }

    private fun safeTrackText(value: String?): String? {
        if (value.isNullOrEmpty() || value.any { it == '/' || it == '\\' || it == ':' }) return null
        val safe = buildString {
            for (character in value) {
                if (length >= 100) break
                if (!Character.isISOControl(character)) append(character)
            }
        }
        return safe.ifEmpty { null }
    }

    private fun trackProperty(index: Int, name: String): Any? {
        val property = "track-list/$index/$name"
        if (name == "id" || name == "demux-channel-count") return MPVLib.getPropertyInt(property)
        if (name in setOf("selected", "default", "forced", "hearing-impaired", "visual-impaired", "external")) {
            return MPVLib.getPropertyBoolean(property) ?: false
        }
        return safeTrackText(MPVLib.getPropertyString(property))
    }

    private fun emitTracks() {
        val count = MPVLib.getPropertyInt("track-list/count")
        val audio = mutableListOf<Map<String, Any?>>()
        val subtitles = mutableListOf<Map<String, Any?>>()
        if (count != null && count >= 0 && count <= MAX_TRACKS) {
            for (index in 0 until count) {
                val type = MPVLib.getPropertyString("track-list/$index/type")
                if (type != "audio" && type != "sub") continue
                val id = trackProperty(index, "id")
                if (id !is Int || id <= 0) continue
                val track = linkedMapOf<String, Any?>(
                    "id" to id,
                    "title" to trackProperty(index, "title"),
                    "lang" to trackProperty(index, "lang"),
                    "codec" to trackProperty(index, "codec"),
                    "selected" to trackProperty(index, "selected"),
                    "default" to trackProperty(index, "default"),
                    "forced" to trackProperty(index, "forced"),
                    "hearingImpaired" to trackProperty(index, "hearing-impaired"),
                    "visualImpaired" to trackProperty(index, "visual-impaired"),
                    "demuxChannelCount" to trackProperty(index, "demux-channel-count"),
                    "external" to trackProperty(index, "external"),
                    "kind" to if (type == "audio") "audio" else "subtitle",
                )
                if (type == "audio") audio.add(track) else subtitles.add(track)
            }
        }
        context.emit("tracks", linkedMapOf("audio" to audio, "subtitles" to subtitles))
    }

    private fun emitError(message: String) {
        context.emit("error", eventMap("message" to message))
    }

    override fun eventProperty(property: String) = Unit

    override fun eventProperty(property: String, value: Long) = endReason.observe(property, value)

    override fun eventProperty(property: String, value: Boolean) {
        if (property == "pause") {
            playbackPaused = value
            publishPlaybackState()
        }
    }

    override fun eventProperty(property: String, value: Double) {
        if (property == "speed" && finite(value) && value >= 0.25 && value <= 4.0) {
            playbackSpeed = value.toFloat()
            publishPlaybackState()
        }
    }

    override fun eventProperty(property: String, value: String?) = Unit

    override fun event(eventId: Int) {
        if (destroyed) {
            if (shutdownPending && eventId == MPVLib.Event.END_FILE) main.post(finishDestroyTask)
            return
        }
        if (eventId == MPVLib.Event.FILE_LOADED) {
            // A late load must not turn an explicit stop into natural completion.
            if (expectedStop || source == null) return
            replacingSource = false
            loaded = true
            val rawDuration = MPVLib.getPropertyDouble("duration")
            val duration = if (rawDuration == null || !finite(rawDuration) || rawDuration < 0) 0.0 else rawDuration
            playbackPositionMs = toMillis(startSeconds)
            playbackDurationMs = toMillis(duration)
            playbackPaused = MPVLib.getPropertyBoolean("pause") == true
            val speed = MPVLib.getPropertyDouble("speed")
            playbackSpeed = if (speed != null && finite(speed)) speed.toFloat() else 1.0f
            main.post {
                if (destroyed || !loaded) return@post
                updateMediaMetadata()
                mediaSession?.isActive = true
                publishPlaybackState()
                syncPlaybackService(true)
            }
            if (destroyed || expectedStop || source == null) return
            context.emit("load", eventMap("duration" to duration))
            emitTracks()
            main.removeCallbacks(progressTick)
            if (startSeconds == 0.0) main.post(progressTick)
        } else if (eventId == MPVLib.Event.END_FILE) {
            val wasLoaded: Boolean
            val action = synchronized(endReason) {
                wasLoaded = loaded
                val result = endReason.consume(expectedStop, replacingSource, source != null, wasLoaded)
                replacingSource = false
                if (result == MpvEndAction.IGNORE) return
                source = null
                loaded = false
                expectedStop = false
                result
            }
            main.removeCallbacks(progressTick)
            stopPlaybackService()
            if (action == MpvEndAction.STOPPED) {
                context.emit("stopped", emptyMap<String, Any>())
                return
            }
            focus.release()
            clearMediaSession()
            if (action == MpvEndAction.COMPLETED) {
                context.emit("end", emptyMap<String, Any>())
            } else {
                emitError(if (wasLoaded) "MPV playback interrupted" else "MPV could not open the playback source")
            }
        } else if (eventId == MPVLib.Event.PLAYBACK_RESTART) {
            if (loaded && startSeconds > 0.0) {
                // FILE_LOADED can still report zero before the initial seek settles.
                startSeconds = 0.0
                main.removeCallbacks(progressTick)
                main.post(progressTick)
            }
            emitTracks()
        }
    }

    override fun surfaceCreated(holder: SurfaceHolder) {
        if (destroyed) return
        MPVLib.attachSurface(holder.surface)
        surfaceAttached = true
        setOption("force-window", "yes")
        MPVLib.setPropertyString("vo", "gpu")
        MPVLib.setPropertyString("hwdec", "auto-safe")
        loadPendingSource()
    }

    // The first EGL swap after rotation can still target the previous buffer.
    // Paused video has no next frame. Ask MPV to re-read the native window
    // dimensions after the swap and redraw the same frame without seeking.
    private val redrawPausedSurface = Runnable {
        if (!destroyed && surfaceAttached && loaded && !audioOnly && playbackPaused) {
            MPVLib.setPropertyString("android-surface-size", "0x0")
        }
    }

    override fun surfaceChanged(holder: SurfaceHolder, format: Int, width: Int, height: Int) {
        view.removeCallbacks(redrawPausedSurface)
        if (!destroyed && surfaceAttached && width > 0 && height > 0) {
            MPVLib.setPropertyString("android-surface-size", "${width}x$height")
            if (loaded && !audioOnly && playbackPaused) {
                view.postOnAnimationDelayed(redrawPausedSurface, 80L)
            }
        }
    }

    override fun surfaceDestroyed(holder: SurfaceHolder) {
        if (!destroyed) detachVideoOutput()
    }

    private fun detachVideoOutput() {
        view.removeCallbacks(redrawPausedSurface)
        if (!surfaceAttached) return
        // Changing VO reinitializes the active decoder. Starting MediaCodec
        // against the null output can block the next synchronous MPV call.
        // Keep the source and playback state intact until GPU output returns.
        if (!destroyed && !audioOnly) {
            MPVLib.setPropertyString("hwdec", "no")
            // Goldfish AVC can stall on midstream MediaCodec reinitialization
            // even after the GPU surface returns. Keep other codecs eligible.
            if (hasGoldfishAvc) {
                val codecs = MPVLib.getPropertyString("hwdec-codecs")?.split(",")
                if (codecs != null && "h264" in codecs) {
                    MPVLib.setPropertyString("hwdec-codecs", (codecs - "h264").joinToString(","))
                }
            }
        }
        // Detach the renderer before the JNI bridge releases the Surface reference.
        MPVLib.setPropertyString("vo", "null")
        MPVLib.setPropertyString("force-window", "no")
        MPVLib.detachSurface()
        surfaceAttached = false
    }

    override fun destroy() {
        if (destroyed) return
        destroyed = true
        PlaybackForegroundService.unregisterObserver(playbackServiceObserverId, this)
        val wasLoaded = loaded
        loaded = false
        main.removeCallbacks(progressTick)
        stopPlaybackService()
        focus.release()
        releaseMediaSession()
        view.holder.removeCallback(this)
        if (source != null && surfaceAttached && wasLoaded) {
            shutdownPending = true
            expectedStop = true
            try {
                MPVLib.command(arrayOf("stop"))
            } catch (_: RuntimeException) {
                finishDestroy()
                return
            }
            main.postDelayed(finishDestroyTask, 1500)
            return
        }
        finishDestroy()
    }

    private fun finishDestroy() {
        if (Looper.myLooper() != Looper.getMainLooper()) {
            main.post { finishDestroy() }
            return
        }
        if (shutdownFinished) return
        shutdownFinished = true
        shutdownPending = false
        main.removeCallbacks(finishDestroyTask)
        MPVLib.removeObserver(this)
        try {
            detachVideoOutput()
        } finally {
            surfaceAttached = false
            MPVLib.destroy()
            if (owner === this) owner = null
        }
    }

    companion object {
        // Accessed only on the Android main thread.
        private var owner: MpvComponent? = null

        // The foreground window receives keys before Android has selected a media button session.
        @JvmStatic
        fun dispatchPlaybackKey(activity: android.app.Activity, event: KeyEvent): Boolean {
            val player = owner ?: return false
            if (player.destroyed || player.source == null || NshView.activity(player.view.context) !== activity ||
                !player.view.isAttachedToWindow || !activity.hasWindowFocus()) return false
            return PlaybackTransport.dispatchKey(event, player::emitMediaCommand)
        }

        private const val MAX_TRACKS = 256
        private const val MAX_SEEK_SECONDS = 86_400.0

        private fun finite(value: Double): Boolean = !value.isNaN() && !value.isInfinite()

        private fun toMillis(seconds: Double): Long {
            if (!finite(seconds) || seconds <= 0) return 0
            val millis = seconds * 1000.0
            return if (millis >= Long.MAX_VALUE) Long.MAX_VALUE else Math.round(millis)
        }

        private fun eventMap(vararg values: Pair<String, Any?>): Map<String, Any?> = linkedMapOf(*values)
    }
}
