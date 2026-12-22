# Optional engine-only NSH Android embedding artifact

The default producer always builds the Windows and Linux/Android platform
packages from the pinned reviewed NSH fork source. The explicit manual
`android_embed` input also builds a separately reviewed Android engine
projection, in a different checkout and Cargo target, without compiling the
Rillframe application.

The source and reviewed engine projection commits pinned in `embed_engine.py`
must be reachable through retained public source refs for Actions full-history
checkout. Their exact trees and the engine sole parent (the reviewed fork source)
are checked before a build; a missing or different commit is never substituted.
The standalone AAR is built for arm64-v8a, armeabi-v7a and x86_64 and checked
for API 28, 16 KiB ELF loads, the host interface and absence of application
classes and JNI paths.

Format-2 provenance records both source revisions and trees and the same
hosted Actions run, attempt and recipe as the platform ZIPs. The existing
artifact name and AAR filename stay stable. The separate read-only-first
release workflow on main validates the same pins before it can publish.

The producer Compat workflow also checks the actual fork source pinned in
`embed_engine.py` against the independent 0.9.0 compatibility suite snapshot.
A change to the release pins triggers the complete compatibility run. Update
the external suite revision only with reviewed upstream baseline changes; do
not substitute moving upstream main or bypass failed assertions.
