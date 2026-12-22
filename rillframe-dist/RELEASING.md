# Versioned NSH package promotion (0.9.0)

First complete the standalone builder on the services branch. Review its
hosted run ID, attempt, recipe commit, independent NSH source commit and Git
tree. The promoter verifies these inputs, payload digests, runtime ABI and
the Ubuntu CLI smoke before touching any release. Existing Releases are
not overwritten; a conflicting draft/tag fails rather than being replaced.

Use the manual workflow with publish disabled first. Once reviewed, dispatch
again with publish
enabled on the protected main ref. The read-only verification job always runs; only the subsequent
publish job receives contents:write. No pushes or tags trigger publishing.

Enable the manual workflow by landing this isolated promotion change on main.
The standalone producer remains independently verified on its services
branch; main is only the promotion entrypoint. Do not overwrite versioned
GitHub Releases. For local read-only verification use promote.py with all
required inputs and --archive-dir if verified copies exist.

## Optional Android embedding AAR

The default promotes the same Windows and Linux/Android toolchain assets as
r3. To add the standalone Android embedding library, explicitly enable
`android_embed` on the independent producer's manual dispatch and wait for
its success. In the manual promoter on `main`, supply that exact run,
attempt, recipe, source and tree, and enable `android_embed` with a new
`nsh-0.9.0-rN` tag (N >= 4). Dry-run first; enable publishing only after review.

The third asset is `rillframe-nsh-0.9.0-android-embed.zip` under the immutable
versioned tag. It contains the original `nsh.aar`, the producer's
`provenance.json`, and `LICENSE-APACHE`, byte-for-byte, in a normalized ZIP.
It does not contain an application, media binaries, keys or a client checkout.
Its format-2 provenance distinguishes the exact reviewed fork source from
its reviewed clean engine projection. Both revisions and trees are pinned in
`embed_engine.py` on the producer and promoter; review the pins together.
Keep the exact source and projection commits reachable through retained public
source refs; the clean engine's sole parent must be the exact fork revision.
The normal platform ZIPs come from that same reviewed fork source. All three
assets still come from the same successful hosted build run, recipe and attempt.
Old mixed AARs cannot be
promoted: the Java classes and native libraries are checked for app-owned
media, PiP, credential-store, service classes and JNI hooks.
The promoter verifies the downloaded Actions archive hash, exact hosted run
and attempt, AAR hash and NSH source, license matching the same run's verified
Windows package, Android API 28 and engine-only host bridge classes, and 16 KiB
ELF LOAD alignment for arm64-v8a, armeabi-v7a and x86_64. Pin the versioned
release URL and ZIP SHA-256; the embedded provenance pins the inner AAR.

Existing releases and drafts are not extended with an AAR. For local
read-only verification of independently downloaded evidence, add
`--android-embed` and put the AAR, provenance, and Apache notice in
`android-embed/` under `--archive-dir` alongside the two existing archives.
This local mode cannot publish. Device/application integration is separate
from dependency promotion.
