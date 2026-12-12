package com.longbridge.nsh;

import android.app.Activity;
import android.content.res.Configuration;
import android.os.Bundle;
import java.util.Collections;

/** The activity of packaged apps (`nsh package --target android`). */
public final class AppActivity extends Activity {
    private NshView view;

    /** Created by the system from the manifest. */
    public AppActivity() {}

    @Override
    protected void onCreate(Bundle state) {
        super.onCreate(state);
        DownloadServiceController.attachActivity(this);
        DevActivity.edgeToEdge(this);
        view = new NshView(this);
        view.registerComponent("streamyfin.mpv", context -> MpvComponentFactory.create(this, context));
        // An app on its own, not a module embedded in another app: no limits.
        view.useStandaloneLimits();
        setContentView(view);
        // Native host APIs can be used by an asset-bundle app too. Initialize
        // optional app-specific storage before either runtime is started.
        try {
            Native.sessionStoreInit(getApplicationContext());
        } catch (UnsatisfiedLinkError ignored) {
            // Other apps may not provide this optional app-specific JNI entry point.
        }
        try {
            Native.downloadServiceInit(getApplicationContext());
        } catch (UnsatisfiedLinkError ignored) {
            // Other apps may not provide this optional app-specific JNI entry point.
        }
        view.registerComponent("streamyfin.pip", context -> new PipComponent(this, view, context));
        if (rustApp()) {
            view.runRustApp("nsh");
        } else view.loadAssetBundle("nsh");
    }

    /** A Rust app (`nsh package --rust` sets the manifest's `com.longbridge.nsh.RUST`). */
    private boolean rustApp() {
        try {
            android.content.pm.ApplicationInfo info = getPackageManager()
                    .getApplicationInfo(getPackageName(), android.content.pm.PackageManager.GET_META_DATA);
            return info.metaData != null && info.metaData.getBoolean("com.longbridge.nsh.RUST", false);
        } catch (android.content.pm.PackageManager.NameNotFoundException e) {
            return false;
        }
    }

    @Override
    public void onConfigurationChanged(android.content.res.Configuration config) {
        super.onConfigurationChanged(config);
        DevActivity.systemBars(this);
        if (view != null) view.reapplyStatusBar();
    }

    @Override
    public void onPictureInPictureModeChanged(boolean enabled, Configuration config) {
        super.onPictureInPictureModeChanged(enabled, config);
        if (view != null) {
            view.send("pictureInPictureModeChanged", Collections.singletonMap("enabled", enabled));
        }
    }

    /** Android 12 and older: the app gets the back button first. */
    @Override
    @SuppressWarnings("deprecation")
    public void onBackPressed() {
        if (view == null || !view.handleBack()) super.onBackPressed();
    }

    @Override
    protected void onDestroy() {
        DownloadServiceController.detachActivity(this);
        view.destroy();
        super.onDestroy();
    }
}
