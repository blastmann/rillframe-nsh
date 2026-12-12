package com.longbridge.nsh;

import android.app.Activity;
import android.view.View;

/** Thin Java ABI adapter; PiP and orientation behavior lives in Kotlin. */
final class PipComponent implements NshComponent {
    private final View view;
    private final AndroidPipController controller;

    PipComponent(Activity activity, NshView nshView, NshComponentContext context) {
        view = new View(activity);
        view.setVisibility(View.GONE);
        controller = new AndroidPipController(
                activity,
                (event, data) -> nshView.send(event, data),
                context::emit);
    }

    @Override
    public View view() {
        return view;
    }

    @Override
    public void setProp(String name, Object value) {}

    @Override
    public void command(String name, Object args) {
        controller.command(name, args);
    }

    @Override
    public void destroy() {
        controller.destroy();
    }
}
