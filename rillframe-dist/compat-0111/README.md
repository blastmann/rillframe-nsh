# System video compatibility probe

Separate from the baseline engine build. Run only on the independent
Actions runner. There is no AAR output, promotion or linked runtime here.

The patch takes the HTTP(S) string overload and focus handling from the
public clean engine at `3c40b578ffc4fd377d57264976c4786ddc32c166`. Only
its VideoAudioFocus.kt enters the mixed compilation. The 0.11.1 base
retains local, extension and APK asset resolution, noisy audio handling,
seek, end, poster and teardown behavior. Opening a source synchronously
can fail. Release it before reporting a message without its URL.

The test drives focus callbacks on the JVM. It cannot establish system
audio routing or actual network playback. Review before folding into the
engine recipe. That step also needs a reviewed Kotlin runtime dependency,
AAR class inventory and device validation. Do not use this probe as an
engine or a substitute for the baseline build.
