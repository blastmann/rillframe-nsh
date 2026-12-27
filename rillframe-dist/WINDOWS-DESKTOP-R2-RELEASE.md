# Reviewed Windows desktop v1-r2 candidate

The consumer ABI baseline remains 1; r2 additionally exports the distinct
desktop v2 create-options table and Windows host v1 owner/wake table. The r1
Release/tag, immutable r1 source ref, r1 workflow and Android package are
unchanged.

- Source ref: codex/windows-desktop-release-source-r2
- Exact source: 10883202d54a918ff24d9b5abda280c2509b897e
- Tree: 13d609a103f41f3364245585c2e5df8b2aab21f7
- Workflow: .github/workflows/rillframe-windows-desktop-release-r2.yml
- Intended Release tag: nsh-windows-desktop-v1-r2 (no release action here).
- Actual candidate artifact: nsh-windows-desktop-v1-r2-package-candidate

The independent first-attempt main workflow uses the existing pinned compiler,
neutral hosted Cargo paths and stable runtime profile, and requires exact PE
exports (old three plus desktop v2 and host v1) and system-only imports as in
r1. The DLL itself must pass the old known packaged JS/v1 regression plus a
new real two-view JS/v2 regression. The latter exercises HWND ownership and
title/client size/initial appearance, the icon policy (an executable icon
takes precedence), wait-only permissions, actual echo promise/post/event
wakes, buffer probes, isolated queue wake, native and ABI close. The pinned
Rust harness separately runs the actual D3D11 owner-lease regression and
5 options / 2 host tests using the same target profile. All must pass before
materializing the ordinary package.

The r2 workspace manifest changed only the existing Windows SDK Security
binding feature; Cargo.lock is unchanged. The actual full audit report
must equal the earlier reviewed 443-package/433-archive graph after
normalizing *only* the exact r2 source revision, tree and one explicitly
pinned workspace manifest SHA. All old notice material is reconstructed
and matched byte-for-byte. The new policy changes only the public source
attribution and adds the two exact headers. The resulting 855 static pins
cover the same 443 package obligations; no new license selection or native
Windows SDK binaries are shipped.

The first actual r2 native run 52111582869 passed both foreign ABI fixtures
and all 8 Rust regressions, but the subsequent own-repository raw GitHub
notice fetch returned HTTP 503 (Backend.max_conn reached). No candidate
archive was uploaded. The corrected recipe reads only the twelve allowlisted
old exact workspace Git blobs from the already checked out full repository
(Cargo.lock, LICENSE-APACHE and ten workspace manifests), with an object type
and size bound, no replacement refs, no lazy fetch or HTTP fallback, and
the same per-file digest and complete notice-stage checks. Only fixed
external public source requests retry transient 429/502/503/504 up to three
total attempts. Unpinned URLs, redirect/404 and any content/hash mismatch
do not retry. An actual local replay materialized all 855 reviewed members
(4,300,795 bytes) with zero own-repository HTTP requests; policy and BOM
byte commitments below are unchanged. A fresh reviewed normal CI build
is still required because the prior tested DLL was never uploaded.

BOM SHA256
15951c76af3b77af3bedcefec2b1fbcd88aa6d4485f71c131feb682590c4c1f4

Policy SHA256
91f4de202bc2001c1d4d09d4198b30346da28558f61f93332819709b644b2753

The four exact output files retain the original names:
nsh-windows-x64-desktop-v1-d3d11.zip, its .sha256,
release-bom.json, and release-receipt.json.
The separate attestation job downloads precisely the same candidate, verifies
the three same-run SHA commitments plus the complete 855-static-pin ZIP
closure, signs the exact ZIP/receipt subjects and re-verifies both. A future
publication must promote only those exact original bytes, not recompile or
repackage. No release or consumer pin exists until actual CI and independent
review are complete. The Rillframe consumer must separately validate the
exact r2 tag/recipe/source, both attestations and all five PE exports, and
keep r1/Android intact until real host integration is accepted.

The existing Homebrew workflow is not part of this independent release.
The actual stable tag family requires all four uploaded SHA-256 asset
records in the exact Release-ID API response before unrelated package jobs
are skipped. Legacy single-asset tag classification and r4 fixture behavior
remain separate.
