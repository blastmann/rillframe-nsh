# Windows 0.11.1 package intake bridge (source-only, no release)

## Observed branch separation

Public #55 head 28ab2cc92180981b511a0d22117eadc1251e5ffe / tree
9fa2f0ecf8a9cbc3f4f1cf405778f4735c5ca326, draft targets public
dot/windows-0111-runtime-observation-v2 base 93a456d2eb2feb8f1ce54ea919a60d1b761c484f.
Current public main 6d56c77708d1f3fa7cf6c342a3031f56b560088f / tree
1cde1492d3bcd6de82e457d81b11baf1ceee2714. Official compare main→#55 replied
404 “No common ancestor”; #55 is not a main-branch release merge. Preserve
the source identity and do not force a rebase or unrelated-history merge.

Main has the legacy r4 production recipe, workflow blob04fdcb45… (7512 B)
with mutually exclusive package_reviewed_r2/r3/r4, build and independent
same-run attestation jobs. #55 has the 42131 B evidence-only workflow blob
dfad2ffd…; it does not contain the legacy build/verify helpers or main release
promotion workflow. The existing Windows desktop-v1-r4 and Android 0.11.1-r1
release are separate; public Android 0.11.1 immutable release asset list
contains Android AAR, Android CLI evidence ZIP, Linux ZIP, manifest and
checksums, no Windows package. Do not substitute the old Windows r4 binary.

## Gate map when the ordinary mapping diagnostic actually passes

No current run was polled for this document. Mapping LISTING is evidence-only,
not a fixture or product pass. Preserve each exact observed result under
original run/recipe/source/target/attempt and actual artifact hash. No historical
nonpass is retroactively promoted.

1. In the existing #55 workflow, the actual step Separate current CPWL
   native-layout preflight (id native_layout) emits
   nsh-windows-0111-standard-native-layout-only/native-layout.json.
   Its run ID and receipt are passed to the existing observe step.
2. Observe locked graph, same-source CLI and Windows DLL/ABI evidence
   (id observe) must perform one exact same-source locked candidate build,
   source-first executable compile and native tests under the actual reviewed
   ordinary scope, direct linker/PE/headers/graph proof. Same-run source-first
   artifact nsh-windows-0111-standard-source-first-only includes
   standard-source-first.json (optional source-first-git-core-observation.json).
   Mapping/listing-only records cannot supply the later source/foreign result.
   Producer artifact nsh-windows-0111-producer-observation-only contains
   producer-evidence.json, cargo-review.json, workspace-asset-candidates.json,
   SHA256SUMS, explicitly no DLL or package. Source-native artifact
   nsh-windows-0111-standard-native-source-only contains
   standard-user-native-plan.json and standard-user-source-evidence.json.
   A source plan-only or source compile-only receipt cannot replace actual
   source fixture execution. The separate native-observation-only role has
   its own predicate; do not claim a role that was not requested/executed.
3. Existing Exact current standard-user three foreign fixtures (id
   standard_foreign) requires actual observe success, standard_source_ready,
   current run ID, same-job layout receipt; it uploads
   nsh-windows-0111-standard-native-foreign-only/summary.json,
   test-desktop-embed.json, test-desktop-host-r2.json, test-desktop-host-r3.json.
   Do not parallelize these actual calls ahead of their prerequisite. Parallel
   fixture preparation and static licensing review are independent work.
4. Qualification of exact raw candidate bytes: complete linked archive/member
   and selected source/rights/notice closure, embedded source obligations,
   runtime redistribution evidence and clean relink, independently reviewed
   immutable retention. ALL current observation artifacts are sanitized
   metadata only, retained seven days. No current path exports the actual
   successful DLL+same-source CLI as an approved release input. Before spending
   another whole producer build, review this missing retention path as its own
   explicit gate: same candidate bytes, known ownership, official job/artifact
   identity, bounded content, no private data, permission to retain. No raw
   binary upload or authority is added by this document or source helper.
5. Package-only main intake against exact retained candidate: independently
   authenticate original producer receipt/run/attempt/artifact and actual
   transport digest, source/tree/lock/toolchain/features/profile/flags, binary
   SHA and raw source+foreign receipt bytes. No claim based on caller metadata
   or a package built from a different fresh DLL. Independently verify later
   closure/rights/relink/retention proof for same binary subject.
6. Separate main package/attestation candidate job, then independently reviewed
   Release from those original bytes (not rebuild/repack). Consumer pin PR only
   after actual release assets/manifest/checksum/signer/ABI identity verified;
   private Rillframe candidate integration and actual Windows playback, view/
   D3D owner/thread/wake lifecycle, resizing, fullscreen and foreground product
   regressions. Keep fallback prior lock until qualified; no default switch.

Historical actual 52686722349 static same-source compile/PE/guard passed but
direct causal link/loaded map absent. 52809009129 had actual same-source
CLI/DLL/direct link/MAP/header3/3, source scope NONPASS ExitStack, no source or
foreign fixtures, cache false/no immutable output retained. 52870602348
retained static import structure, not native runtime proof. These are reusable
as original evidence, diagnosis and regression baselines only; not reusable
binary inputs. Preserve reviewed source/patch material, exact graph/licensing
baselines and compatible compiler dependency intermediates if they actually
exist under exact cache identity (source/tree, lock, target/features/profile,
toolchain/linker/flags); compilation cache is not evidence. One fresh full
candidate build is unavoidable if no immutable binary survives. No duplicate
workflow per individual gate.

## Finite proposed package bridge

The added windows_0111_package_intake_contract.py and tests are a dormant,
pure strict data-shape proposal based on the observed public workflow contracts.
They enforce same subject/source/run/attempt/job binding across the five
same-job artifacts, exact file-role names, distinct official artifact IDs, raw
DLL and same-source CLI commitments, strict separate later review roles tied
to the same subject and package input BOM/policy/source closure/transport hashes.
Even a valid synthetic declaration returns SHAPE_VALID_NOT_ADMITTED. No code
reads a candidate file, talks to GitHub, creates ZIP, signs, dispatches or
publishes; all authority fields false. This deliberately prevents synthetic
tests or metadata-only receipts from becoming release proof.

After the actual mapping/native/retention gates are admitted, implement only:
- A separate trusted main intake adapter (future file windows_0111_verified_input.py),
  following the existing verify-windows-desktop-attested-input.py separation.
  Validate official producer/candidate receipts, exact archive/file size/SHA,
  provenance, actual reviewed source and raw byte transport, required subject
  identities and rights/relink evidence. No policy self-attestation and no
  old r4 expected DLL/notice counts transplanted.
- A package-only writer (future build-windows-0111-desktop-package.py) using
  reviewed deterministic archive/BOM/receipt primitives from
  build-windows-desktop-release.py, not build-windows-desktop-r2-release.py
  build() (that checks historic fixed source and compiles r4). Require the
  already-qualified exact input, no Cargo, no source worktree, no implicit
  recompile or native test skip; verify source/subject before and after staging.
  New versioned receipt/asset names and policy/BOM for the 0.11.1 graph, exact
  ABI exports/header/CLI compatibility, complete notices and framework rights.
  The old recipe's four normal release files are ZIP, ZIP.sha256, BOM, receipt;
  candidate packaging may additionally require a distinct versioned CLI asset.
  Do not fix final names until actual content/consumer contract is reviewed.
- Extend the existing main rillframe-windows-desktop-release-r2.yml with one
  explicit default-false mutually exclusive 0.11.1 package-only branch/job,
  never enabling old r2/r3/r4 build logic in that branch. Existing current
  build/verify/attest job semantics, artifacts, tags, versions remain byte
  compatible. Use the main legacy sequence Verify exact downloaded reviewed
  package and emit two subject hashes → Attest exact reviewed ZIP and
  authenticated receipt → Recheck immutable downloaded reviewed package
  after attestation as the design precedent; actual new verifier/subject set
  must be reviewed. No new workflow needed. Promotion can add a separate
  reviewed Windows profile to existing main rillframe-promote.yml after
  package/attestation/rights gate, leaving Android immutable release unchanged.
  All new inputs and active paths intentionally NOT implemented in this patch.

The bridge cannot resolve #55/main source ancestry. Keep the actual #55 source
revision as a distinct independently reviewed candidate identity, package on
the main distribution lane only after verified artifact transport. This avoids
overwriting old producer workflow or blindly cherry-picking hundreds of
unrelated source files. Exact source provenance is preserved across the explicit
candidate→intake→attestation→Release→consumer chain. No push, workflow edit,
dispatch, package, release, consumer change or candidate run performed here.
