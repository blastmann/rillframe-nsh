# System video compatibility probe

Separate from the baseline engine build. Run only on the independent
Actions runner. There is no AAR output, promotion or linked runtime here.

The patch takes the HTTP(S) string overload and focus handling from the
public clean engine at `3c40b578ffc4fd377d57264976c4786ddc32c166`. Only
its VideoAudioFocus.kt enters the mixed compilation. The 0.11.1 base
retains local, extension and APK asset resolution, noisy audio handling,
seek, end, poster and teardown behavior. Opening a source synchronously
can fail. Release it before reporting a message without its URL.

The standalone probe drives focus callbacks on the JVM. It extracts the
Rust MediaSession arm and byte writer for the Java model, and exercises
source routing and cleanup with inert Android doubles. It does not run
JNI, request real audio focus, or perform network playback.

The separate candidate workflow also consumes these patches to build
the clean AAR. See [the build recipe](../../candidate/README.md) for
inputs and external runtime requirements. The probe alone produces
no distributable artifact.
