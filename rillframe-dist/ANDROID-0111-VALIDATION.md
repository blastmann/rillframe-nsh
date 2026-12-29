# NSH 0.11.1 Android/TV migration (validation only)

This candidate contains the four reviewed source increments from the exact upstream
v0.11.1 tree (Android host, packaging and API 28 profile, video focus, and Popover).
The source-parent tree is `bbba838d7894066a5218b1d921cc4bc3294a0285`.
It is deliberately **not releasable**: compact Sheet exit is not yet ported. Android
command 71 now belongs to MediaSession. A new command must be paired with a proven
capture-before-remove/delete core reconciliation order and native lifecycle regression.
Do not publish, update consumer locks, or treat this as full Android/TV acceptance.

The registered fork-specific `rillframe-packages.yml` has a separate optional manual candidate mode for
`blastmann/rillframe-nsh` on `dot/nsh-0111-android-validation`. Dispatch only once
after reviewing the exact candidate revision and tree; inputs must match the actual
checkout. The default-branch registration stub is already present and remains unchanged. This
branch-specific workflow does not change upstream Android CI or any default branch,
and does not authorize a dispatch. With the candidate option false nothing builds.

The guarded hosted runner executes source regression, exact named Rust tests
(including an explicit test-list and one-pass result check), and the existing
injected Kotlin focus fixture. Separate single-ABI jobs compile the native and
Java/Kotlin Android host for arm64-v8a, armeabi-v7a, and x86_64 on Ubuntu 24.04
with pinned Rust 1.99.1, the existing Temurin Java 21 action pin, Android platform
35/build-tools 35.0.0/NDK 30.0.16248370, and Kotlin 2.1.20. CI logs contain the
actual ELF/DEX/JAR and marker hashes if successful; no artifact is published.
Dependency resolution is locked to the exact upstream Cargo.lock.

Limits: this is synthetic host/source and cross-compile validation, not actual
JNI execution in the Rillframe app, APK packaging, device/TV playback, user-profile
testing, Sheet acceptance, Store acceptance, or release approval. Full producer
reproducibility, native ABI, package provenance and independent consumer admission
are separate gates. No signing key, credential or publishing permission is needed.
