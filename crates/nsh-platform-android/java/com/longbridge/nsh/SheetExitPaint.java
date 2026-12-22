package com.longbridge.nsh;

import android.animation.ValueAnimator;
import android.graphics.Bitmap;
import android.graphics.Canvas;
import android.graphics.ColorFilter;
import android.graphics.Paint;
import android.graphics.PixelFormat;
import android.graphics.Rect;
import android.graphics.drawable.Drawable;
import android.view.View;
import android.view.ViewGroup;
import android.view.animation.PathInterpolator;

/** Paint only: lives on the outgoing dialog's overlay, never in its view or focus tree. */
final class SheetExitPaint extends Drawable implements View.OnAttachStateChangeListener {
    // Bound the synchronous UI-thread capture and never capture activity content.
    private static final long MAX_PIXELS = 2_097_152;
    private final ViewGroup host;
    private Bitmap panel;
    private final Rect frame;
    private final Rect scrim;
    private final int scrimColor;
    private final float distance;
    private final Paint paint = new Paint(Paint.FILTER_BITMAP_FLAG);
    private final ValueAnimator animator = ValueAnimator.ofFloat(0, 1);
    private float progress;
    private boolean stopped;

    /**
     * Capture while the live dialog is still attached, before its child deletes and inset changes.
     * If unavailable, the caller must still dismiss immediately. The supplied scrim color includes
     * its currently visible alpha (which can be less than the fully open alpha during a swipe).
     */
    static SheetExitPaint capture(ViewGroup host, View source, View scrimArea, int scrimColor,
                                  float distancePx, long durationMs, float[] curve) {
        if (!host.isAttachedToWindow() || !source.isAttachedToWindow() || !scrimArea.isAttachedToWindow()
                || !source.isShown() || !ValueAnimator.areAnimatorsEnabled() || durationMs <= 0
                || !Float.isFinite(distancePx) || distancePx < 0
                || host.getDisplay() == null || source.getDisplay() == null
                || source.getDisplay().getDisplayId() != host.getDisplay().getDisplayId()) return null;
        int width = source.getWidth(), height = source.getHeight();
        if (width <= 0 || height <= 0 || (long) width * height > MAX_PIXELS) return null;
        Rect panelFrame = relativeFrame(host, source);
        Rect dimFrame = relativeFrame(host, scrimArea);
        if (!Rect.intersects(panelFrame, new Rect(0, 0, host.getWidth(), host.getHeight()))) return null;
        try {
            Bitmap bitmap = Bitmap.createBitmap(width, height, Bitmap.Config.ARGB_8888);
            source.draw(new Canvas(bitmap));
            SheetExitPaint result = new SheetExitPaint(host, bitmap, panelFrame, dimFrame, scrimColor, distancePx);
            result.animator.setDuration(durationMs);
            result.animator.setInterpolator(new PathInterpolator(curve[0], curve[1], curve[2], curve[3]));
            return result;
        } catch (RuntimeException | OutOfMemoryError ignored) {
            // For example a hardware-only drawable on the software snapshot canvas.
            return null;
        }
    }

    private static Rect relativeFrame(ViewGroup host, View child) {
        int[] hostOrigin = new int[2], childOrigin = new int[2];
        host.getLocationOnScreen(hostOrigin);
        child.getLocationOnScreen(childOrigin);
        int left = childOrigin[0] - hostOrigin[0], top = childOrigin[1] - hostOrigin[1];
        return new Rect(left, top, left + child.getWidth(), top + child.getHeight());
    }

    private SheetExitPaint(ViewGroup host, Bitmap panel, Rect frame, Rect scrim, int scrimColor, float distance) {
        this.host = host;
        this.panel = panel;
        this.frame = frame;
        this.scrim = scrim;
        this.scrimColor = scrimColor;
        this.distance = distance;
        setBounds(0, 0, host.getWidth(), host.getHeight());
        animator.addUpdateListener(a -> {
            progress = (float) a.getAnimatedValue();
            invalidateSelf();
        });
        animator.addListener(new android.animation.AnimatorListenerAdapter() {
            @Override public void onAnimationEnd(android.animation.Animator a) { stop(); }
        });
    }

    /** The inert paint keeps the dialog surface until the tail finishes. */
    private Runnable releaseWindow;

    void start(Runnable releaseWindow) {
        if (stopped) { releaseWindow.run(); return; }
        this.releaseWindow = releaseWindow;
        if (!host.isAttachedToWindow()) { stop(); return; }
        host.addOnAttachStateChangeListener(this);
        host.getOverlay().add(this);
        animator.start();
    }

    /** Cancel on re-open, route/window replacement, or once the fading paint has left. */
    void stop() {
        if (stopped) return;
        stopped = true;
        animator.removeAllListeners();
        animator.removeAllUpdateListeners();
        animator.cancel();
        host.getOverlay().remove(this);
        host.removeOnAttachStateChangeListener(this);
        panel = null;
        Runnable release = releaseWindow;
        releaseWindow = null;
        if (release != null) release.run();
    }

    @Override public void onViewAttachedToWindow(View v) {}
    @Override public void onViewDetachedFromWindow(View v) { stop(); }

    @Override public void draw(Canvas canvas) {
        if (panel == null) return;
        float remaining = 1 - progress;
        paint.setColor(scrimColor);
        paint.setAlpha(Math.round((scrimColor >>> 24) * remaining));
        canvas.drawRect(scrim, paint);
        paint.setAlpha(Math.round(255 * remaining));
        canvas.save();
        canvas.translate(0, distance * progress);
        canvas.drawBitmap(panel, null, frame, paint);
        canvas.restore();
    }

    @Override public void setAlpha(int ignored) {}
    @Override public void setColorFilter(ColorFilter ignored) {}
    @Override public int getOpacity() { return PixelFormat.TRANSLUCENT; }
}
