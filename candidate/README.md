# NSH 0.11.1 build candidate

The immutable source is [longbridge/nsh v0.11.1](https://github.com/longbridge/nsh/tree/9b9260cd8ce04e797729e424c6188f79715bce85).
Commit `9b9260cd8ce04e797729e424c6188f79715bce85` points to tree
`e496987694122c944f96afd6172b954a14aa07db`. See source.py for the
Cargo.lock and Apache license checksums. Never build from the enclosing
repository's source tree. The recipe revision is the Actions head SHA.

The [workflow](../.github/workflows/nsh-0111-candidate.yml) runs on changes
to the candidate branch. Each job checks out fresh public inputs. Review
the job and attempt together with the receipt. Only candidate artifacts
are retained. No signing, release, promotion or linked host is involved.

| Target | Changes from the pinned source | Verification |
| --- | --- | --- |
| Linux and Windows CLI | None | Locked release build, exact version and revision, help and binary hash |
| Android embedding | Apply mixed.patch (API 28 and Kotlin) and video.patch, then reverse both | Before/after hashes, no-dev AAR, exact manifest, baseline and keep rules, Java 17 classes, ELF ABI and 16 KiB LOAD alignment, Java/Kotlin consumer compilation |
| Windows backend | Apply windows-keyup.patch and windows-window-data.patch only in this test checkout | Enter/Space on release, auto-repeat, focus loss, modal, alert and popup unit tests |

The second Windows patch carries [upstream #8974](https://github.com/longbridge/nsh/commit/19ffae1995e43ec5635334ba41bc0ed54a8ef6f7)
on the pinned 0.11.1 source. The Windows test checks the resulting window.rs
blob and requires the window initialization, failure cleanup, dispatch and
key release regressions to run. It reverses both patches after the tests.
The isolated review branch runs just this job. Neither CLI nor the AAR
incorporates this test overlay. It does not change a shipped desktop host.

Use the upstream Popover and Sheet. Do not reapply the former backdrop
or exit extensions. Opcode 71 belongs to MediaSession. A later exit
extension needs its own reviewed opcode and encoder/decoder tests.
The Android candidate contains the clean engine in arm64-v8a,
armeabi-v7a and x86_64. The old service-bearing build and promotion
workflows remain separate. These candidates do not establish device
behavior, redistribution readiness or downstream compatibility.

For offline review with the public source checked out in upstream, run
`python -B candidate/wire.py upstream` and
`python -B -m unittest discover -s candidate -p 'test_android*.py'`.
Only the dedicated Actions workflow builds the binaries.


## Android delta from the unmodified video baseline

Use [the compatibility inputs](../rillframe-dist/compat-0111) with the
pinned upstream checkout. The only additional source file is
[VideoAudioFocus.kt](https://github.com/blastmann/rillframe-nsh/blob/3c40b578ffc4fd377d57264976c4786ddc32c166/crates/nsh-platform-android/kotlin/com/longbridge/nsh/VideoAudioFocus.kt).
The recipe checks its revision and digest. The video patch selects string
HTTP(S) sources, releases after synchronous failure and manages focus.
The xtask patch is a zero-context patch against a SHA-256 checked file.
It compiles that helper before javac. Kotlin stdlib 2.1.20 is external.
Never inject it into classes.jar or include the earlier service tree.

The job checks the packaged helper on the JVM and records the class list,
patch digests, external stdlib digest and AAR members in candidate.json.
Check the receipt against the same workflow attempt. The first baseline
at 36d4d88 does not contain these changes. Do not mix the two batches.
