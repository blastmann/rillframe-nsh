package com.longbridge.nsh;

import android.annotation.SuppressLint;
import android.content.Context;
import android.graphics.Bitmap;
import android.graphics.Matrix;
import android.graphics.SurfaceTexture;
import android.graphics.drawable.Drawable;
import android.media.AudioAttributes;
import android.media.MediaPlayer;
import android.view.MotionEvent;
import android.view.Surface;
import android.view.TextureView;
import android.widget.ImageView;
import android.widget.MediaController;
import java.util.Objects;

/**
 * `<video>`: a {@code MediaPlayer} drawing into a {@code TextureView} (which,
 * unlike a SurfaceView, transforms, clips and animates like any view).
 * `controls` attaches the platform's {@code MediaController}.
 */
@SuppressLint("ViewConstructor")
final class VideoBox extends WidgetBox implements TextureView.SurfaceTextureListener,
        MediaController.MediaPlayerControl {
    private final TextureView texture;
    private final ImageView poster;
    private Images.Image posterImage;
    private final NshView host;
    private MediaPlayer player;
    private Surface surface;
    private String source;
    private String posterSource;
    /** The poster has not been replaced by the video's first frame. */
    private boolean posterVisible;
    /** The video drew a frame since it was opened. */
    private boolean framed;
    private boolean prepared;
    private boolean paused, muted, repeat;
    /** The `paused` prop last configured (the controller plays and pauses without it). */
    private boolean pausedProp;
    private float volume = 1, rate = 1;
    /** 0 cover, 1 contain, 2 stretch. */
    private int resizeMode = 1;
    private float progressInterval = 250;
    /** 0 default, 1 playback, 2 mix with others. */
    private int audioSession;
    private final VideoAudioFocus focus;
    private int videoWidth, videoHeight;
    private MediaController controller;
    private final Runnable progress = this::progress;

    VideoBox(Context context, Mounter mounter, NshView host, int id) {
        super(context, mounter, id, new TextureView(context));
        this.host = host;
        focus = new VideoAudioFocus(context, this::audioAttributes, () -> apply(true),
                () -> notifyFocus(true, false), interrupted -> notifyFocus(false, interrupted));
        texture = (TextureView) widget;
        texture.setSurfaceTextureListener(this);
        poster = new ImageView(context);
        poster.setVisibility(GONE);
        addView(poster);
    }

    void configure(String source, String poster, boolean paused, boolean muted, float volume, float rate,
            boolean repeat, int resizeMode, boolean controls, float progressInterval, int audioSession) {
        // `paused` is acted on when it changes (or for a new source):
        // `start()` on a video that ended plays it over, and one the
        // controller paused would play on, whenever another prop (the
        // volume, say) changed.
        boolean toggled = paused != pausedProp || !Objects.equals(source, this.source);
        pausedProp = paused;
        if (toggled) this.paused = paused;
        this.muted = muted;
        this.volume = volume;
        this.rate = rate;
        this.repeat = repeat;
        this.progressInterval = progressInterval;
        // A player takes its audio attributes before it prepares: another
        // session opens the source again.
        boolean reopen = audioSession != this.audioSession && player != null;
        if (audioSession != this.audioSession) {
            this.audioSession = audioSession;
            focus.release();
        }
        if (resizeMode != this.resizeMode) {
            this.resizeMode = resizeMode;
            fit();
            applyPosterScale();
        }
        if (!Objects.equals(poster, posterSource)) {
            posterSource = poster;
            posterVisible = poster != null && !framed;
            showPoster();
        }
        if (controls && controller == null) {
            controller = new MediaController(getContext());
            controller.setMediaPlayer(this);
            controller.setAnchorView(this);
        } else if (!controls && controller != null) {
            controller.hide();
            controller = null;
        }
        if (!Objects.equals(source, this.source) || reopen) {
            this.source = source;
            open();
        } else {
            apply(toggled);
        }
    }

    private void open() {
        release();
        framed = false;
        posterVisible = posterSource != null;
        showPoster();
        if (source == null) return;
        MediaPlayer p = new MediaPlayer();
        player = p;
        p.setOnPreparedListener(mp -> {
            if (mp != player) return;
            prepared = true;
            // A paused player draws nothing until it seeks: show the first frame.
            if (paused) mp.seekTo(0);
            mounter.eventMap(id, Native.LOAD, new String[] {"duration", "width", "height"},
                    new Object[] {mp.getDuration() / 1000.0, (double) mp.getVideoWidth(), (double) mp.getVideoHeight()});
            apply(true);
        });
        p.setOnVideoSizeChangedListener((mp, w, h) -> {
            videoWidth = w;
            videoHeight = h;
            fit();
        });
        p.setOnCompletionListener(mp -> {
            if (mp != player) return;
            mounter.event(id, Native.END);
            if (repeat) {
                mp.seekTo(0);
                apply(true);
            } else {
                removeCallbacks(progress);
                // It stopped: the other apps' audio may play again.
                focus.release();
            }
        });
        p.setOnInfoListener((mp, what, extra) -> {
            if (what == MediaPlayer.MEDIA_INFO_BUFFERING_START || what == MediaPlayer.MEDIA_INFO_BUFFERING_END) {
                if (mounter.wants(id, Native.BUFFER)) {
                    mounter.eventMap(id, Native.BUFFER, new String[] {"isBuffering"},
                            new Object[] {what == MediaPlayer.MEDIA_INFO_BUFFERING_START});
                }
            }
            return false;
        });
        p.setOnErrorListener((mp, what, extra) -> {
            if (mp == player) {
                prepared = false;
                removeCallbacks(progress);
                focus.release();
                mounter.eventMap(id, Native.ERROR, new String[] {"message"},
                        new Object[] {"media error " + what + " (" + extra + ")"});
            }
            return true;
        });
        if (surface != null) p.setSurface(surface);
        AudioAttributes attributes = audioAttributes();
        if (attributes != null) p.setAudioAttributes(attributes);
        if (mounter.wants(id, Native.LOAD_START)) mounter.event(id, Native.LOAD_START);
        try {
            host.setMediaSource(p, source);
            p.prepareAsync();
        } catch (Exception e) {
            mounter.eventMap(id, Native.ERROR, new String[] {"message"}, new Object[] {String.valueOf(e.getMessage())});
        }
    }

    /**
     * Applies the playback properties to a prepared player; `toggled`: it
     * plays or pauses as `paused` says.
     */
    private void apply(boolean toggled) {
        MediaPlayer p = player;
        if (p == null || !prepared) return;
        float v = muted ? 0 : Math.max(0, Math.min(1, volume));
        p.setVolume(v, v);
        if (toggled) {
            if (!focus.canPlay(audioSession == 1, paused)) {
                if (p.isPlaying()) focus.pausePlaying(paused, p::pause);
            } else if (!p.isPlaying()) {
                p.start();
            }
        }
        applySpeed(p);
        removeCallbacks(progress);
        if (p.isPlaying()) postDelayed(progress, (long) progressInterval);
    }

    /** Sets `rate` on a player that plays: setting a speed starts playback. */
    private void applySpeed(MediaPlayer p) {
        if (p.isPlaying() && rate > 0 && p.getPlaybackParams().getSpeed() != rate) {
            p.setPlaybackParams(p.getPlaybackParams().setSpeed(rate));
        }
    }

    private void progress() {
        MediaPlayer p = player;
        if (p == null || !prepared || paused) return;
        if (mounter.wants(id, Native.PROGRESS)) {
            mounter.eventMap(id, Native.PROGRESS, new String[] {"currentTime", "duration"},
                    new Object[] {p.getCurrentPosition() / 1000.0, p.getDuration() / 1000.0});
        }
        postDelayed(progress, (long) Math.max(16, progressInterval));
    }

    void seek(float seconds) {
        if (player != null && prepared) player.seekTo((long) (seconds * 1000), MediaPlayer.SEEK_CLOSEST);
    }

    /** Scales the picture inside the view by `resizeMode`. */
    private void fit() {
        int w = texture.getWidth(), h = texture.getHeight();
        if (w == 0 || h == 0 || videoWidth == 0 || videoHeight == 0) return;
        Matrix m = new Matrix();
        if (resizeMode != 2) {
            // The texture stretches the picture to the view: undo, then fit.
            float sx = (float) videoWidth / w, sy = (float) videoHeight / h;
            float s = resizeMode == 0
                    ? Math.max((float) w / videoWidth, (float) h / videoHeight)
                    : Math.min((float) w / videoWidth, (float) h / videoHeight);
            m.setScale(sx * s, sy * s, w / 2f, h / 2f);
        }
        texture.setTransform(m);
        texture.invalidate();
    }

    @Override
    protected void onSizeChanged(int w, int h, int oldw, int oldh) {
        super.onSizeChanged(w, h, oldw, oldh);
        fit();
        fillPoster(w, h);
        if (posterVisible && poster.getDrawable() == null) showPoster();
    }

    /** Shows `posterSource` under the video until its first frame. */
    private void showPoster() {
        setPoster(null);
        if (!posterVisible || posterSource == null) return;
        applyPosterScale();
        int maxPx = Math.max(getWidth(), getHeight());
        if (maxPx <= 0) return;
        String uri = posterSource;
        Images.Image cached = mounter.images.request(uri, maxPx, 0, (image, error) -> {
            if (!posterVisible || !Objects.equals(uri, posterSource) || image == null) return;
            setPoster(image);
        });
        if (cached != null) setPoster(cached);
    }

    private void setPoster(Images.Image image) {
        if (image != null) image.retain();
        if (posterImage != null) posterImage.release();
        posterImage = image;
        if (image != null && image.content instanceof Bitmap) poster.setImageBitmap((Bitmap) image.content);
        else poster.setImageDrawable(image == null ? null : (Drawable) image.content);
        poster.setVisibility(image == null ? GONE : VISIBLE);
    }

    private void applyPosterScale() {
        poster.setScaleType(resizeMode == 0
                ? ImageView.ScaleType.CENTER_CROP
                : resizeMode == 2 ? ImageView.ScaleType.FIT_XY : ImageView.ScaleType.FIT_CENTER);
    }

    private void fillPoster(int w, int h) {
        Box.Frame f = Box.frame(poster);
        f.left = 0;
        f.top = 0;
        f.right = w;
        f.bottom = h;
        Box.place(poster);
    }

    void hidePoster() {
        posterVisible = false;
        setPoster(null);
    }

    @Override
    public boolean onTouchEvent(MotionEvent e) {
        if (controller != null && e.getActionMasked() == MotionEvent.ACTION_UP) {
            if (controller.isShowing()) controller.hide(); else controller.show();
            return true;
        }
        return super.onTouchEvent(e) || (controller != null && e.getActionMasked() == MotionEvent.ACTION_DOWN);
    }

    private void release() {
        removeCallbacks(progress);
        prepared = false;
        if (player != null) {
            player.release();
            player = null;
        }
        focus.release();
    }

    /**
     * The attributes of `audioSession`'s sound: speech, for `playback` and
     * `mixWithOthers`; none (the player's own) for `default`.
     */
    private AudioAttributes audioAttributes() {
        if (audioSession == 0) return null;
        return new AudioAttributes.Builder()
                .setUsage(AudioAttributes.USAGE_MEDIA)
                .setContentType(AudioAttributes.CONTENT_TYPE_SPEECH)
                .build();
    }

    private void notifyFocus(boolean paused, boolean interrupted) {
        if (player != null && prepared && mounter.wants(id, Native.PROGRESS)) {
            mounter.eventMap(id, Native.PROGRESS, new String[] {"currentTime", "duration", "audioFocusPaused", "audioFocusInterrupted"},
                    new Object[] {player.getCurrentPosition() / 1000.0, player.getDuration() / 1000.0, paused, interrupted});
        }
    }

    void destroy() {
        if (controller != null) controller.hide();
        release();
        if (surface != null) {
            surface.release();
            surface = null;
        }
    }

    // --- TextureView.SurfaceTextureListener ------------------------------------

    @Override
    public void onSurfaceTextureAvailable(SurfaceTexture st, int width, int height) {
        surface = new Surface(st);
        if (player != null) player.setSurface(surface);
        fit();
    }

    @Override
    public void onSurfaceTextureSizeChanged(SurfaceTexture st, int width, int height) {
        fit();
    }

    @Override
    public boolean onSurfaceTextureDestroyed(SurfaceTexture st) {
        if (player != null) player.setSurface(null);
        if (surface != null) {
            surface.release();
            surface = null;
        }
        return true;
    }

    @Override
    public void onSurfaceTextureUpdated(SurfaceTexture st) {
        framed = true;
        if (posterVisible) hidePoster();
    }

    // --- MediaController.MediaPlayerControl ------------------------------------
    // The controller plays and pauses the player directly; JS learns about it
    // only through progress (like the native controls on Apple).

    @Override
    public void start() {
        paused = false;
        apply(true);
    }

    @Override
    public void pause() {
        paused = true;
        apply(true);
    }

    @Override
    public int getDuration() {
        return player != null && prepared ? player.getDuration() : 0;
    }

    @Override
    public int getCurrentPosition() {
        return player != null && prepared ? player.getCurrentPosition() : 0;
    }

    @Override
    public void seekTo(int pos) {
        if (player != null && prepared) player.seekTo(pos);
    }

    @Override
    public boolean isPlaying() {
        return player != null && prepared && player.isPlaying();
    }

    @Override
    public int getBufferPercentage() {
        return 0;
    }

    @Override
    public boolean canPause() {
        return true;
    }

    @Override
    public boolean canSeekBackward() {
        return true;
    }

    @Override
    public boolean canSeekForward() {
        return true;
    }

    @Override
    public int getAudioSessionId() {
        return player != null ? player.getAudioSessionId() : 0;
    }
}
