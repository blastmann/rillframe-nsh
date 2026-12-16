# Optional engine-only NSH Android embedding artifact

The default producer always builds the existing Windows and Linux/Android
platform packages from the pinned legacy base. The explicit manual
`android_embed` input also builds a separately reviewed Android engine
projection, in a different checkout and Cargo target, without compiling the
Rillframe application.

The reviewed engine source commit (`29acd7feb`) must be reachable in the
public repository for Actions full-history checkout. Its exact tree
(`7fd6b2c8f`) and sole legacy parent (`00f0c4f26`) are checked before a build;
a missing or different commit is never substituted. The stand-alone AAR is
built for arm64-v8a, armeabi-v7a and x86_64 and checked for API 28, 16 KiB ELF
loads, the host interface and absence of application classes and JNI paths.

Format-2 provenance records both source revisions and trees and the same
hosted Actions run, attempt and recipe as the platform ZIPs. The existing
artifact name and AAR filename stay stable. The separate read-only-first
release workflow on main validates the same pins before it can publish.
