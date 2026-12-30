# Frozen Android/CLI NSH 0.11.1 four-patch resolver result (candidate only)

These two files are the exact byte-for-byte output of the isolated resolver-only
GitHub Actions run, not a manually edited or production lock. Existing default producer path, upstream lock, published binaries and consumer
default remain unchanged.
The earlier AAR and Linux CLI were built against the original lock, not this one.

- Upstream source: longbridge/nsh 9b9260cd8ce04e797729e424c6188f79715bce85,
  tree e496987694122c944f96afd6172b954a14aa07db.
- Original Cargo.lock: 218725 bytes, SHA256 b1654ecddebcfddec14f23cce0442e708479602df4f28f6cbdbdf417a68e9cb0.
- Resolver recipe: c69bcdb121adf92ed3e7c18d471b1f1db6d0ea5e,
  tree 1337bdb0d162a58d4980853965e002b50c3bee43; existing workflow 454414093,
  manual attempt 1, run 52722704409, job 163172201872 (SUCCESS, 40 seconds).
- Actual artifact 18229705153, ZIP 52819 bytes, SHA256 a00949473ce29a741e2ba52b55282093556184efcf3ca73a846c1dbce4e87c80.
- Retained generated Cargo.lock: 218725 bytes, SHA256 0b58cd784cf0d8ab668538f6f6a476515331dba3afc38f7dbc514fcbe74d14b4.
- Retained sanitized resolver-receipt.json: 3509 bytes, SHA256 fdcd6edf875ba4c853f3e8a7fc25d5aa946facac0a1b23a8765b0b9ba9455ab6.
- Original API job log: 123793 bytes, SHA256 47033ad3393e2b2a8f0ea8ce5a8e0c629fa657a7be60dd1ac2e79aba4f20aa05.

Actual Cargo updated crc32c 0.6.8 -> 0.6.9, escape-simd 0.1.0 -> 0.1.1,
json-escape-simd 3.1.2 -> 3.1.3, base-encode 0.3.1 -> 0.3.2. Independent
semantic lock review found exactly eight raw changed lines; 852 package identities
before/after, 809 registry and 43 workspace, common checksums and normalized lock
edges unchanged. The hosted resolver compared actual selected normal/build edges
and features before/after each exact patch mapping: Android 463, 461, 467;
Linux CLI 636. The sanitized receipt carries canonical graph digests. Raw metadata
was not exported, so subsequent independent review must not relabel this as raw
graph replay. Four exact archives matched registry checksums; nine root notice
candidates were observed, not approved. DOM migration was not requested.

## Frozen selection boundary

The pure select_lock helper defaults to the exact original lock. It accepts the
frozen candidate only with candidate_only=True and the exact reviewed candidate
SHA, with original lock identity, immutable generated lock and actual receipt
hashes, four-pin semantic lock comparison, source/run/target/archive bindings,
and explicit false authority. The helper returns bytes and never writes, runs
Cargo or changes source state. The existing producer now has a source-only
default-false use_frozen_four_patch_lock option; the resolver-only mode excludes
it. A future independently approved Android candidate run must set it explicitly
alongside candidate=true and android_only=true, with exact reviewed head/tree.
The hosted stage binds the own-fork recipe and isolated upstream checkout,
atomically materializes only the exact frozen lock, and requires exactly
Cargo.lock modified. All Cargo fetch/metadata/build calls remain locked; no
solver is invoked inside the producer job. The frozen graph digests are checked
before build and in the actual material observer. The new candidate manifest
binds the selected lock, actual AAR hash, recipe/run and prior resolver evidence,
and is additionally included in the artifact attestation. Original mode stays
default and rejects substituted lock. The CLI source candidate is prepared separately but the existing Android-only workflow does not activate it.
The first candidate-only Android run below failed at the strict root-object witness; previous native evidence is unchanged.

No native/build/relink proof, rights decision, release, workflow activation or
consumer change is implied. Existing seven native cases apply only to their
previous exact AAR/CLI pair. New binary behavior requires the appropriate four
patch regressions and next paired native verification. Remaining grants,
embedded data, linked closure and actual relink remain separate release gates.


## Remaining exact source/notice dispositions (not approval)

The previous public source-archive review retained the original typedmap 0.6.0
archive SHA256 63278e72ed4f207eb3216c944cbafb35bdb656d2eab97ef73c0c165a1cd3e319
and its actual README SHA256 c3efc5de26f3f8e158086f38e4c1cc2acfee3287c7c591ac3ec0928fcc54c117;
async-scoped 0.9.0 archive SHA256 4042078ea593edffc452eef14e99fdb2b120caa4ad9618bcdeabc4a023b98740
and actual README SHA256 b52c09491ad2196d013e98d78c463b0bb3073d29e8bf17ad6135e6613d7ab327.
Historical README/manifests were compared to their exact publisher source,
with MIT/Apache-2.0 dual grant metadata; typedmap references missing root
license files and async-scoped links named licenses. No source literal copyright
was found in the scoped prior archive review. Preserve original archive README,
manifest, author fields and historical source correspondence; do not create a
new copyright holder/year or replace missing original notices with an inferred
one. An independent rights reviewer must determine the actual license election,
canonical license terms if consistent with the genuine grant, original source
attribution and required inherited notices. No legal approval or author contact
is implied. The mac/futf DOM option remains separate, as do Sonic-rs borrowed
SIMD source attribution, QuickJS, generated data and font/source/relink evidence.


## Linux CLI frozen candidate: explicit driver preflight blocker

The prior actual Linux CLI used host target output target/release/deps and the
implicit rustc driver. The direct root witness requires exactly one original
explicit canonical linker argument and must not replace an implicit ambient
cc. The separate frozen Linux source path is therefore intentionally blocked
before any compiler or CLI execution while REVIEWED_LINUX_DRIVER is absent.
No Linux producer job is added, no driver path is guessed, and the existing
Android-only workflow/default remains unchanged.

A future separately approved public hosted read-only preflight must identify
the exact explicitly selected absolute canonical driver spelling and resolved
regular file, exact bytes/SHA256, path and resolved-path tokens, installed
package/toolchain provenance and exact runner/source/recipe/run. No implicit
which/cc fallback or assumption that a current driver is the historical one.
Retain the sanitized source observation and independently review the exact pin
before adding it to source; the actual new root witness must compare the same
held driver bytes/argv and root objects. New frozen CLI candidate explicitly
passes its reviewed linker, uses --locked, and binds the selected lock, actual
CLI bytes/version, recipe/run and driver observation pin in the receipt and
material report. Historical CLI evidence is not reused for these new bytes.
No native/relink/rights/release approval is implied by the preflight or source.


## Actual frozen Android root witness NONPASS and synthetic grammar preflight

Manual run 52725790809, job 163182641734, recipe f851cd5042665bbda35c5fba4127e0447d1c9f84,
tree d6a25939ad4d6b67daee381b500fd2e9efb5ac86, attempt 1. Actual source and
observer tests, fresh exact SDK/Kotlin/root driver preflight, selected frozen
lock and all three target graph gates passed (steps 1–13). Step 14 stopped
at the first arm64 root-link witness with ROOT_OBJECT_SCOPE, exit 2, after
dependency compilation. The real linker did not run for that root. The
rustc diagnostic omitted two object filenames, so the failing exact parent
or basename predicate is not known. No AAR, attestation or artifact retained;
steps 15/16 skipped. Actual API job log 366203 bytes SHA256
8a029c3ac47dcb7f9de96d896a4f9037ba2fea43f9597420c84a17cd93ed503f.
Previous exact AAR maps had two direct deps rcgu objects for each ABI,
including arm64 nsh.0qvebi35yymqbpqeq4v9cio9d.rcgu.o and
nsh.nsh.2f78ad6ce9faaf22-cgu.0.rcgu.o; both match the existing grammar.
No assumption is made that the new objects have those names or parent.

The source-only root_scope_preflight_only option defaults false and excludes
all producer/resolver/frozen/witness activation inputs. It uses the existing
pinned Rust 1.99.1/aarch64 target and fresh exact prior SDK driver pins. A tiny
synthetic dependency-free package named nsh-platform-android 0.11.1, lib
nsh cdylib+rlib, release opt3/fat LTO/codegen1 and the actual three build.rs
Android link arguments exercises the same root observer/witness proxy. It
requires the explicit pinned NDK driver but intentionally stops with sentinel
86 before real linker execution; Cargo expected exit 101. Only bounded
sanitized object-scope categories and hashes, with safe crate-generated
basenames inside exact deps or immediate rustc-shaped child, are retained.
No raw object bytes, arbitrary filenames, actual producer build, native
execution, SDK/license change, relink or release. Strict product root scope
acceptance remains unchanged. A synthetic observation may explain current
rustc path/name grammar but does not prove the actual full producer's omitted
objects. Actual synthetic preflight run 52728975811/job 163193362363, recipe
495af8e6d85a780014e0ce0b0fc4ada867cf29ed/tree 2d57b5876d67c53228fbc8c9333cc293703c553c,
attempt 1 SUCCESS in 33s; artifact 18231302611, ZIP 1219 bytes SHA256
04c29a5bea24aba40129d638416271940a46c077c3ec469b47092fbd2bf6e88a, receipt
2083 bytes SHA256 9917cf463ac01e66040a755b879b3ba28cb1e92f910e9bec77173240c578c6f5.
Both actual synthetic objects had the expected direct deps parent and then-current
sixteen-hex grammar; sentinel exit 86/Cargo exit 101, real linker not invoked.
Synthetic observation did not prove the previous full product's omitted names.

## Actual diagnostic full root failure and pinned compiler grammar correction

Manual diagnostic run 52729312232/job 163194510331, exact same recipe 495af8e6
and tree 2d57b587, attempt 1. Steps 1–13 passed again; first arm64 root linker
stopped at ROOT_OBJECT_SCOPE, step 14 NONPASS after 12m8s. Actual bounded
diagnostic reported parentMatches=true, parentRelation=EXPECTED_DEPS_DIRECT,
nameGrammarMatches=false for ordinal 1 basename
nsh.nsh.7608eb93fdf002d-cgu.0.rcgu.o. Basename SHA256
9ad0183b649a862041e1fd80b435586018f11e3a215a1c95f0152521278a91b6,
pathTokenSha256 9c24ab3498538b4a543a7878c46c394a41299d8756055530d6d59a34a17f31de
matches the exact public hosted deps path plus captured name. Actual log
365741 bytes SHA256 0a906f8665af553ac4a86d6b09c0c025c566256722d7a8ee4b2e58ac249b6cee.
No AAR, real first root link, attestation or artifact. The failure is the
fifteen-digit stable CGU hash, not its parent directory.

The actual hosted rustc 1.99.1 verbose commit is
58cf8f9c35b355199727627d07ae34a4e2846d67 (2026-10-13). Exact primary source:
- [CodegenUnitNameBuilder](https://github.com/rust-lang/rust/blob/58cf8f9c35b355199727627d07ae34a4e2846d67/compiler/rustc_middle/src/mono.rs#L660-L690),
  Git blob dc9a94f79aa0f9b5da16f1d1e647150cd6ca0f16: lower hex minimum width 8.
- [StableCrateId](https://github.com/rust-lang/rust/blob/58cf8f9c35b355199727627d07ae34a4e2846d67/compiler/rustc_span/src/def_id.rs#L144-L216),
  blob 43a0d18cde4357f0375dd7ae486e868bc0798507: 64-bit hash with formatter forwarding.
- [Hash64](https://github.com/rust-lang/rust/blob/58cf8f9c35b355199727627d07ae34a4e2846d67/compiler/rustc_hashes/src/lib.rs#L23-L72),
  blob c8f3057dac5fc26da8c243f95d8a978ee8cc00b7: u64, lower-hex formatting.
- [Non-incremental CGU naming](https://github.com/rust-lang/rust/blob/58cf8f9c35b355199727627d07ae34a4e2846d67/compiler/rustc_monomorphize/src/partitioning.rs#L475-L501),
  blob 1b3e411312ca6b227994a2288ed0aac99686aa78: numbered CGU suffix.

The stable CGU hash subpattern alone admits canonical minimum eight lowercase
hex digits: exactly eight may be zero-padded; nine through sixteen must start
nonzero. The outer Cargo extra-filename, separate base36 object name,
direct parent, held file/ELF/count/map and receipt gates remain unchanged.
No path broadening, arbitrary name pattern, real production retry or
release follows solely from this correction; actual next candidate approval
and independent verification remain required.
