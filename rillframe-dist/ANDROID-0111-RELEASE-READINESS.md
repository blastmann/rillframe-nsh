# Android NSH 0.11.1 independent package readiness

Existing milestone PR #53, producer recipe `8fc0559353ab37abfd9d658bf4da084c2a85138a`. Windows producer/notice/DOM milestones remain separate. This is a source/evidence plan, not a release or package authorization. Do not require the Windows runtime graph to finish before preparing Android-specific proof; do not change Windows or r6 rollback locks.

## Preserved actual evidence

[Producer 52673869493](https://github.com/blastmann/rillframe-nsh/actions/runs/52673869493) all four jobs passed; exact Android AAR and same-run Linux CLI independently rehashed, metadata/ABI/ELF/class inventory and lifecycle/focus JVM tests verified. [Generic patched-AAR retest 52678325049](https://github.com/blastmann/rillframe-nsh/actions/runs/52678325049/job/163026015282) passed all seven ordered native cases, verified host/guest APK identity, exact SDK license restored, and naturally drained emulator/ADB groups with empty ports and zero forced kills. Case 6 is host-only admission policy, not decoder rejection. The earlier old AAR generic pass and prior RETIRED_A failure remain distinct; no specific causal attribution. Durable sanitized [receipt](android-0111-native-retest-receipt.json), SHA256 `b7b234336ace127aafd30e7340b8100f817ba5ff479053f799bfc4f047b72453`. Only public typed summary with raw log/metadata hashes; no raw logs, binaries, credentials, paths, private application or media included.

## Why current promotion must not be reused

The existing `rillframe-promote.yml`, `promote.py` and `embed_release.py` require the exact old `nsh-0.9.0-rN` services workflow, old source and release schema, both legacy Windows and Linux/Android desktop/toolchain packages, and optional separate clean embedding. The stable 0.9.0-r6 release contains three assets. Current 0.11.1 candidate wrappers contain only Apache license, AAR and `candidate.json` or Linux CLI and `receipt.json`; they are explicitly candidate-only, not formal release assets. No producer attestation or complete dependency notice/source evidence is established by the read-only candidate workflow. Never rename or repackage a candidate and call it an approved release.

The Rillframe consumer's existing `scripts/nsh-0.9.lock.json`, `scripts/import-nsh-0.9-dist.py`, `scripts/prepare-nsh-0.9-linux.py`, `scripts/update-prebuilt-lock.py`, and `scripts/build-android-product.sh` encode the 0.9.0 source/manifest/schema/tag and same-release Windows/Linux/Android invariants. That shared lock currently pins the r6 rollback. The candidate AAR excludes the legacy services tree and packages a Kotlin helper whose stdlib 2.1.20 is external. Actual standalone generic fixture uses this external stdlib; private host wiring and packaging have not been validated. A direct version/URL/lock-only replacement is unsafe.

## Next executable milestones (existing PR #53; no per-step PRs)

1. **Android-specific source and graph evidence (candidate-only)**: from the exact public upstream `9b9260cd8ce04e797729e424c6188f79715bce85` tree `e496987694122c944f96afd6172b954a14aa07db`, exact Cargo.lock, video/mixed patches and prior focus helper revision/digest, obtain actual locked normal/build graph per Android ABI and Linux CLI host in hosted CI. Capture exact source/archive hashes, linked/static/dynamic membership, generated bindings, external Kotlin stdlib and all corresponding source/rebuild instructions, upstream and patch notices including dependencies and native components. Reconcile all candidate/archive/compiled inputs with output member hashes; review redistribution rights and notice/source completeness independently. An Apache root LICENSE alone does not prove transitive closure. If linked/source/notice observations require rebuilding, perform in a new reviewed one-shot evidence lane and re-prove exact artifact identities; do not substitute a new binary for the already tested candidate.
2. **Narrow immutable Android promotion**: design versioned independent asset contract (proposed tag `nsh-android-v0.11.1-r1`, not reserved or published), separate from Windows desktop. Use one Android AAR package and matching Linux CLI package from the same exact reviewed candidate attempt; include strict schema/provenance, SHA256SUMS, exact source/patch/graph/toolchain/notice materials, external stdlib identity and verified reconstructability. No raw application/signing material. New explicit default-false, read-only dry-run promotion gate in existing milestone; verify actual producer repository/branch/workflow/run/attempt/head/tree/outer sizes/digests, inner inventory, ABI alignment, class helper, native fixture evidence receipt binding, and no missing/surplus assets. Test malformed/wrong old release or mixed attempts, duplicate path/traversal, ambiguous source/notice and unsupported ABI failures. Generate verifiable GitHub artifact provenance attestation in reviewed official workflow with minimum scoped permissions, verify signer/repo/workflow/digest before any promotion. The previous candidate permissions did not create such attestation. Publish only after exact independent approval and dry run, immutable new tag/assets, never mutate r6 or tag/latest/default aliases. No publish now.
3. **Private consumer shadow integration**: add separate Android-only 0.11.1 lock/import/validator/toolchain and explicit opt-in lane while preserving the existing shared r6 default and stable Windows desktop lock. Use new archive/provenance schema, exact Linux compiler/AAR/external Kotlin stdlib; verify package identity and all users of the prior `linux-x64-android` runtime/service layout and source fallback. Keep app-owned Rust host/JNI/services independent. Compare API/wire capabilities (MediaSession opcode 71, nested view, VideoBox focus and terminal destroy, popover/sheet/back behavior); verify exact private application host build, legal package materials, phone/TV native and physical device matrix, playback/session revoke and rollback. Do not declare generic x86_64 proof as physical product acceptance. Only then consider explicit Android consumer default update, independent review and rollback trial.

**Decision:** independently preparing/releasing Android/CLI is technically possible without Windows once its own official package/source/rights/attestation gates pass and consumers keep split locks. Current status remains Android producer PASS, generic 7/7 PASS, formal redistribution and official package promotion NOT_RUN, private product acceptance NOT_RUN. No tag, release, default switch or Windows change.

## Executable intake prepared (still blocked)

`android_0111_release_gate.py` and its tests validate the exact historical public candidate wrapper IDs, run/attempt/source identity, immutable member hashes and native fixture receipt. The optional exact reviewed evidence input validates four-target graph/source/BOM/notice ID coverage and reviewed bundle hashes, then independently rehashes the exact bounded content-addressed source/notice objects (no missing or extra inventory). This is structure and material-byte checking, not a substitute for verifying actual linked graph completeness, correspondence or redistribution rights. The optional candidate-origin attestation check uses `gh attestation verify` with exact repository, producer workflow, source/signer digest and ref, denies self-hosted, and rejects empty results. No existing attestation is claimed. Even when all local structural checks pass, this entry never publishes or returns release clearance, because official package/independent legal and source evidence still require their own reviewed stage.

The next executable read-only hosted check is materializing `android-0111-release-audit.yml.in` as `.github/workflows/rillframe-promote.yml` on validation-only `dot/android-0111-release-audit` (registered workflow ID 454414093), after independent exact source/tree review. Manual attempt1 only with `candidate=true`, exact `expected_head`/`expected_tree`; no publish input, contents/actions read only. It downloads only the two pinned public artifacts under finite limits, confirms actual intake status, and succeeds only as `CANDIDATE_INTAKE_PASS_RELEASE_BLOCKED`, not as a release pass. Main legacy promotion is untouched. No new PR or additional workflow registration. No dispatch yet. The next separately reviewed build stage must acquire actual source/linked graph/notice and official attestations before adapting this gate to a releasable immutable package; if newly built bytes differ, repeat the native fixture with exact new pins.

## Cross-run candidate package contract (new exact material inputs; source-only)

The historical intake above remains unchanged and must not accept new material observation wrappers. The current reviewed direction is one independent Android/CLI versioned package, separate from Windows. Linux material job163043677955, run52683704954 attempt1, source recipe `a8708e3f7b80828ce47088cfa4ae22cdd36d7655` / tree `b1e9eb9c55048bba2e047221cee32d71e9038824`, succeeded even though the same run's Android job failed in locked metadata. Linux artifact18214056730 exact ZIP59,834,673B SHA256 `b7aea55a629eb02780e42c47692428f1112161246fb10678d99d8839d7f8a05d`, CLI146,509,416B SHA256 `4b5c9bdda72f86cabb871f3286adf5a297509d4fad04df37e4a6c3f4b610e94b`, report671,458B SHA256 `3c274b2c05df8600eff0d1a4820b9ff068a0488114756b894952006786389d21`. Both actual subject attestations verified (public own hosted source/ref/signer and actual invocation run52683704954/attempts/1), 636 declared package candidates,623 exact registry archives and13 workspace,1005 notice rows/376 exact candidate notice objects,358 observed files and17 unresolved link tokens,7 redacted map lines. **Not** a complete linked BOM, corresponding-source or redistribution decision. Do not repeat Linux simply to create a same-run pair. Android-only next actual candidate run52686404141 job163052467528 uses recipe `bda1c3d9c598d5e05922f0019fd0410a6674417d` / tree `820f61aaf025272ff7f19811523d78f9ccbddffa` and the same upstream9b9260cd/treee4969876/locked graph. Its artifact bytes, report, SDK receipt and attestation are intentionally not populated until actual success and independent review. If this pinned Android run changes, independently review and version the source gate; no dynamic fallback or rescue by an older artifact.

`android_0111_cross_run_promotion.py` implements the following offline-byte plus live identity validation and deterministic **candidate** packaging path. It reuses the existing release gate's material ID/inventory and content-addressed object checks and clean upstream AAR verifier. It is not the old same-run intake and never assigns a formal release or consumer default authorization.

1. `pair.json` is canonical UTF-8 JSON (`pack`: sorted keys, compact ASCII encoding and one trailing LF) with schema=1, scope `android-cli-cross-run-candidate-pair`, exact upstream/version/tree/lock, `producers` = independently reviewed android and exact pinned linux descriptors. Linux includes recipe/tree/run/job/artifactId/zipBytes/zipSha256/productBytes/productSha256/reportSha256/receiptSha256; Android requires the same shape plus `sdkSha256`, exact reviewed current recipe/tree/run/job and independently checked actual artifact IDs, sizes and hashes. `fixture` binds a separate future actual generic recipe/tree/run/job/receiptSha256/logSha256/logBytes. The external approved SHA256 must equal the actual canonical pair bytes; a prior same-run fixture or older artifact cannot satisfy it.
2. The executable verifies exact material ZIP bytes and complete safe member inventory, candidate producer identities, actual raw link and packaged bytes for all simulated targets, Android AAR clean host/JVM/ABI/minSDK/16KiB checks, map raw/exported/gzip identities and explicit redaction counts, all original content-addressed notice objects. It independently fetches actual GitHub artifact, run, specific named successful job and Git commit tree (Linux overall failure is allowed ONLY for the exact separately successful Linux job). `gh attestation verify` for each product and material report requires exact public repo/workflow/ref/source+signer digest, hosted only, actual run invocation and exact full subject set, including new Android SDK report. No output assembled by offline structure alone.
3. New actual paired generic fixture (existing `codex/nsh-0111-generic-nested-view` validation lineage, same neutral seven groups): after re-verifying the new AAR and new Linux CLI's actual wrappers/members, emit once `PAIR_INPUTS_OBSERVED` with canonical JSON of `producerPairSha256` = SHA256(pack({upstream,producers})), exact Android AAR SHA, exact Linux CLI SHA and both artifact IDs. Independently reviewed `native-receipt.json` binds this identity and future fixture recipe/tree/run/job/attempt1/result PASS, exact seven ordered case names, instrumentation0/code-1, zero unknown/stale, exact host/guest APK SHA, original SDK restore, clean natural teardown. The gate checks exact raw GitHub job log bytes using the existing approved job log access, actual input marker, actual native instrumentation and matching installed APK, teardown marker, successful run/job and Git source tree. Do not reuse the older 52678325049 fixture. The only permitted next fixture is real new pair validation with unchanged neutral scope and independently approved source/SDK permissions. No product/device acceptance is inferred.
4. Independent `review-directory` contains `review.json`, original `source-inventory.json`, `graph.json`, `bom.json`, `notice-manifest.json`, `rebuild.md`, plus `link-reconciliation.json`, `redistribution-review.json`, `relink-receipt.json`, and `materials/` of exact ordinary content-addressed bytes. `review.json` schema1 scope `android-cli-cross-run-candidate-material-review` binds canonical pair SHA, each actual evidence file SHA, independentReview/rightsReview/linkedClosureReview/correspondingSourceReview/relinkReview all GO only after real independent review. Supply a separate approved SHA of exact review bytes; no placeholder or approved string substitutes for these decisions. Graph covers the three Android ABIs and Linux x64, with exact source/notice/BOM and rights coverage. Each target link reconciliation binds material report/raw map SHA and every observed declared package (selected material, build-only material, or reviewed not linked), original notice SHA list, actual observed linked file SHA and source ID, every unresolved token and redacted-line SHA including multiplicity, plus additional generated/native/embedded material IDs with actual evidence objects. A nonmaterial resolution must itself have corresponding reviewed proof bytes. Source archive SHA must match the actual observed registry checksum for included declared materials. Per-material redistribution decision must have exact corresponding proof object, never inferred from Cargo license text. Per-target actual rebuild/relink receipt must bind original linked binary SHA, actual rebuilt/relinked SHA, PASS and exact proof object. The validator verifies complete structural identity coverage and actual content-addressed bytes; independent policy/technical review must assess linkage, redistribution and correspondence before approving these bytes. The current 17 unresolved Linux tokens and seven redacted lines prevent any default inferred closure.

Executable (all required future inputs are intentionally absent until reviewed):

```sh
python3 -B rillframe-dist/android_0111_cross_run_promotion.py \
  --android-artifact <exact-reviewed-android-wrapper.zip> \
  --linux-artifact <exact-reviewed-linux-wrapper.zip> \
  --pair <pair.json> --pair-sha256 <independently-approved-pair-sha256> \
  --native-receipt <native-receipt.json> --native-log <raw-actual-job.log> \
  --review-directory <exact-reviewed-evidence-dir> --review-sha256 <independently-approved-review-sha256> \
  --candidate-output <fresh-isolated-output-dir>
```

Without `--candidate-output` all validation still runs and produces no package. With it, only after all actual gates, deterministic candidate assets: `nsh-android-0.11.1-r1.aar` (exact raw AAR), `nsh-linux-x64-0.11.1-r1.zip` (exact executable and original Apache notice), `nsh-android-cli-0.11.1-r1-evidence.zip` (reviewed material evidence, source/notice/rights/relink objects, actual producer receipts and sanitized maps, new paired receipt and verified producer provenance), `candidate-manifest.json` and `SHA256SUMS`. ZIP member bytes are reverified. Candidate manifest binds both exact producer identities, upstream, reviewed pair/native/rights digest, assets and Kotlin external runtime/version, minSDK/ABI. It explicitly sets formalReleaseAuthorized/publishAuthorized/consumerDefaultAuthorized false. The executable cannot create tags, contact Store, upload user data or change a lock. Exact raw job log stays separate, not republished; its actual hash is bound by the pair.

**Next official workflow** (separate future independent gate): existing registered `rillframe-promote.yml` in a validation-only ref, exact expected recipe/tree/attempt1, manual candidate flag default false, contents/actions read only and narrow OIDC+attestation writes for exactly the newly assembled candidate assets/manifest/checksums. Use the command above with exact reviewed public source/evidence input objects; rehash the already-built producer artifacts, never rebuild Linux to simulate common run. Verify the resulting candidate package attestations and receipts independently. Only then can a separately approved public formal-release invocation use the proposed `nsh-android-v0.11.1-r1` tag and write Release assets; no existing stable r6/Windows release or default substitution. Formal release finalizer and private split-lock importer must require exact authorized official release/matching provenance; this candidate manifest, test receipt or same-run historical intake cannot be treated as formal release approval. No actual cross-run candidate assembly, package attestation, rights, formal release or private native/device acceptance is claimed in this source candidate.

The future paired fixture must use exact named GitHub steps: `Verify exact cross-run producer artifacts and assemble neutral APK` emits the pair marker once; `Prepare only reviewed missing official emulator and API35 image` emits one SDK restoration; `Execute exact neutral APK native acceptance` emits actual OWNER stage rows. The validator accepts only actual job/step/timestamp stdout, requires unique ordered START/OBSERVE/PASS critical rows, exact pre-drain and final natural-drain markers, empty owned process groups/ports and zero forced kills. Duplicate, late, contradictory or malformed critical rows are nonpass even if the whole log digest is resealed. Workflow command printouts and source-test marker lines are not native acceptance. Live GitHub retrieval is bounded during read (2 MiB API/attestation; 8 MiB job log), not after an unbounded capture.

## New frozen Android candidate material checkpoint (not a paired release)

Actual hosted Android run [52731933172](https://github.com/blastmann/rillframe-nsh/actions/runs/52731933172)
job 163203373999 / attempt 1, recipe 480b82165cde7a72d417e2f90f26649954c49c60
tree cc194d938a88f4336c463c8f5ad7b157d6644549, succeeded in 32m14s with
the frozen four-patch lock SHA256 0b58cd784cf0d8ab668538f6f6a476515331dba3afc38f7dbc514fcbe74d14b4.
Artifact 18233559457, 93,194,546 bytes SHA256 2d8165804169ad5e936acce2375dd46979d359bb3caf07dbe4aff5ad5676a99c.
New AAR SHA256 2579ab1ffd509ea2097e3a43fb06583125ecac4b87527de262e1e8348c5bb124.
The independent actual review verified all four exact producer attestations,
three packaged ELF/raw link identities and all six actual held root witness
objects. The durable [separate candidate checkpoint](android-0111-frozen-android-material-observation.json)
SHA256 a0b78a165a1131b2d561e31208c66f0223e92498d9c5375eb52057583bb66a75
retains the exact four subject pins, per-target graph/source/notice counts,
actual root/map/ELF hashes, missing root-notice candidate rows and required gates.
The checkpoint verifier takes only the exact already-built public artifact and
this manifest, reads the actual material/notice/map bytes without rebuilding
or packaging, and never grants release or consumer authority:

```sh
python3 -B rillframe-dist/android_0111_frozen_android_material_manifest.py \
  --artifact <exact-18233559457-wrapper.zip> \
  --manifest rillframe-dist/android-0111-frozen-android-material-observation.json
```

Actual declared graph counts 463/461/467, exact registry source archive candidates
453/451/457 and ten workspace packages each. Source unresolved count zero is
not corresponding-source or rights approval. Actual notice rows 818/814/826
all source-byte matched, 309 distinct retained notice objects; 25 registry and
10 workspace packages per ABI have no root notice candidate. This is not a
finding that all those packages lack a legal grant or are linked. All six
previously unresolved root path tokens now have actual held root source witness
candidates; raw object bytes not retained, eight redacted map lines per ABI,
linked closure/corresponding source/redistribution review/relink remain blocked.
Actual Android selects crc32c/escape-simd/json-escape-simd patch notices;
base-encode, typedmap and async-scoped are not selected in these Android
graphs (Linux separate), mac/futf and DOM remain distinct from these four
patches. Sonic-rs inherited SIMD attribution, QuickJS/native/embedded/generated
data/fonts and exact relink materials require independent disposition.

Existing historical pair dc2c5ed1…706c and its actual generic seven cases remain
valid only for the previous AAR/CLI pins documented above. They do not validate
this frozen Android AAR. The formal same-lock Linux CLI has not been built
(reviewed explicit Linux driver discovery/witness pending), and the new exact
paired native test has not run. Existing historical intake and cross-run
promotion validators/pins remain unchanged by this checkpoint. No candidate
package, formal release, consumer default or rights approval is implied.

## Frozen Android no-build source and notice supplement (not rights approval)

The exact [source/notice candidate manifest](android-0111-frozen-source-notice-closure-candidates.json)
SHA256 68f8232f31c208b44a75c83fd152b016e4251be09fc718012449f0d41a12f865
binds the previous actual material checkpoint, 35 original missing-root rows,
and a separate [31-object text-only archive](android-0111-frozen-source-notice-objects.zip)
SHA256 c1fa3a145f8d5849b2ee268aef97f96ff99f9d8a217006690ba16d1ba939a5ba.
It does not contain the AAR, compiled objects, toolchain binaries, or raw maps.

* All ten workspace package manifests at the exact upstream source declare
  workspace-inherited Apache-2.0. The exact root LICENSE-APACHE text is
  10,297 bytes and is also present byte-identically in the producer recipe.
* All 25 registry archives were rehashed against the actual lock/graph,
  including 48 historical publisher-source sample pins. Twenty-four have
  exact historical publisher source/notice correspondence candidates, 17
  distinct root notice objects, and ten additional QuickJS and RaTeX objects.
* The remaining registry package, mac 0.1.1, now has full source correspondence:
  all 12 published archive file bytes match the exact upstream immutable
  reem/rust-mac revision 66afc663b68a65633ea165c742b5a9c6734581c2.
  Original Cargo.toml and README are retained as exact grant/attribution
  evidence; no bundled root license text is present and common publisher
  license paths were not returned. Its dual MIT/Apache declaration is not a
  fabricated copyright or rights approval. Apache-2.0 is a possible independent
  disposition; the official https://www.apache.org/licenses/LICENSE-2.0.txt
  was read as 11,358 bytes SHA256 cfc7749b96f63bd31c3c42b5c471bf756814053e847c10f3eb003417bc523d30.
  Preserve original author/grant and any actual applicable attribution.
  Section 4 requires furnishing the license, marking modified source files,
  retaining applicable source notices, and carrying relevant NOTICE contents
  when the work includes a NOTICE. Do not invent a holder/year or imply the
  license election or its obligations have been independently approved.

Observed linked archive basename candidates are present for 17/18/18 of the
35 missing-root rows across the three ABIs. JNI has multiple declared versions
and multiple matching archives; matching by basename alone cannot prove which
version contributed bytes. mac has no direct matching basename, which does not
prove absence of macro-expanded, generated or LTO material. Root-only notices
do not close QuickJS native/WASI/stdlib, borrowed Sonic-rs SIMD, RaTeX mhchem,
fonts, generated browser data, Rust/NDK static runtime, or remaining redacted
link-map input/member identity. Independent review must resolve actual origin
and distribution obligations of all shipped material, not just metadata.

To satisfy the existing engineering relink gate, use exact frozen source lock
and reviewed toolchain/driver, preserve sufficient real link inputs and command
identity to independently reproduce/relink the actual root; compare bytes or
record a new actual producer receipt and validate a genuinely new artifact.
The existing root witness retained hashes but not object bytes; this no-build
checkpoint cannot manufacture an actual relink or authorize another compile.
The Apache license option does not itself assert a relink obligation; this is
the existing engineering release policy. Linux same-lock candidate and new
paired native acceptance are separate and remain NOT_RUN for this checkpoint.

Read-only exact integrity verification:

```sh
python3 -B rillframe-dist/android_0111_frozen_source_notice_candidates.py \
  --checkpoint rillframe-dist/android-0111-frozen-android-material-observation.json \
  --manifest rillframe-dist/android-0111-frozen-source-notice-closure-candidates.json \
  --objects rillframe-dist/android-0111-frozen-source-notice-objects.zip
```

This verifies source/notice candidates only. Rights, linked closure, actual
relink, formal packaging, release, and consumer default remain blocked.
