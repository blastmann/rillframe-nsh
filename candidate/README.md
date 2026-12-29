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
| Android embedding | In xtask only, raise the minimum from API 26 to 28 during the build, then restore the file | Before/after hashes, no-dev AAR, exact manifest, baseline and keep rules, Java 17 classes, ELF ABI and 16 KiB LOAD alignment, Java/Kotlin consumer compilation |
| Windows backend | Apply windows-keyup.patch only in this test checkout | Enter/Space on release, auto-repeat, focus loss, modal, alert and popup unit tests |

Use the upstream Popover and Sheet. Do not reapply the former backdrop
or exit extensions. Opcode 71 belongs to MediaSession. A later exit
extension needs its own reviewed opcode and encoder/decoder tests.
The Android candidate contains only the upstream engine in arm64-v8a,
armeabi-v7a and x86_64. The old service-bearing build and promotion
workflows remain separate. These candidates do not establish device
behavior, redistribution readiness or downstream compatibility.

For offline review with the public source checked out in upstream, run
`python -B candidate/wire.py upstream` and
`python -B -m unittest discover -s candidate -p 'test_android*.py'`.
Only the dedicated Actions workflow builds the binaries.
