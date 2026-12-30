# NSH 0.11.1 Windows producer observation (not release material)

This non-main candidate branch reuses the existing desktop producer Action path
for an explicitly selected, first-attempt observation of an independently
reviewed commit and tree. It **cannot create a GitHub Release, promote a
candidate, upload a DLL/CLI, package an archive, or approve a release policy**.
It writes only four bounded, sanitized evidence files to an Actions artifact.
The existing r2/r3/r4 producer workflow on main is not modified.

The previously compiled source is `2216608bb9ffe4df3b27f1dce71cb1196ec05aab`,
tree `a8134a857dc4188b8406cdd9de3ff29a8748ede1`, run 52571014046 attempt 1.
Its 21 source tests passed. This recipe candidate may add only the exact
review helpers, synthetic fixtures, aggregate C header fixture and workflow;
no Rust source or Cargo lock differs from the compiled source. The new branch
records both identities in the result. Old recipe reference
`490c58c3fc9d7147eb9223cd81ac7964358b586c` is preserved as provenance, not reused
as an approval for new code.

## Hosted observations

1. Resolve the actual locked target `x86_64-pc-windows-msvc` graph, exact
   desktop feature selection, registry archive checksums and candidate notice
   hashes. Record normal and build-only scopes and public workspace asset
   candidates. This is not a linked BOM, complete native inventory or license
   compliance finding.
2. Build `nsh-cli` and `nsh-platform-windows` from the same exact 0.11.1 source,
   locked with Rust 1.99.1, in fresh neutral hosted scratch. Require the stable
   CLI identity `nsh 0.11.1 (<first seven hex digits of the exact recipe HEAD>)`;
   the pinned upstream build script stamps this revision rather than returning
   a bare version. The evidence verifier repeats the same exact identity check.
   The first observation run (52575667934) built the CLI but stopped on the old
   bare-version assertion; its failure receipt remains unchanged. Compile the
   generic and D3D synthetic fixtures with the exact CLI, and build the release
   DLL. The historical 0.9 fixture compiler is not used.
3. Hash the six unchanged public ABI headers, compile three C layout fixtures,
   verify the exact six PE exports, path normalization and actual direct/delay
   import inventory. For either successful observation the verifier requires
   all three C checks, a closed AMD64 PE identity and matching DLL digest, then
   recomputes the old import contract rather than trusting its declared verdict.
   The old r4 import contract is still strict. **If any
   import differs, the lane emits IMPORT_REVIEW_REQUIRED and does not load the
   DLL or run D3D/native ABI tests until a new independent policy review.**
4. Only on exact old import compatibility, use the previous owned Windows
   Job capture for three original foreign ABI tests, 21 individually verified
   native Rust regressions and the real D3D owner fixture; check the tested DLL
   stays byte exact. All run in ephemeral hosted runner context, not the user's
   computer. A positive ABI observation still has graph approval false.

The observed DLL remains in disposable runner scratch. No binary or raw link
map is uploaded. `producer-evidence.json`, `cargo-review.json`,
`workspace-asset-candidates.json`, and `SHA256SUMS` are the only artifact
members. The receipt has publishEligible, noticePolicyApproved,
linkedBomVerified, releaseAuthorized and all other release authority flags
false, including when an ABI observation passes. Failure after graph
observation can retain a bounded failure receipt without reporting a CI pass.

## Separate required release review

The old r4 443-package graph, 856 static materials, BOM and policy do not apply
to 0.11.1. Review actual graph/source/license obligations, changed native
imports, relevant embedded notices, linked inventory, source correspondence,
relink evidence and publish-safe toolchain configuration. Only after this may
a distinct exact 0.11.1 package producer contract create the four canonical
release-input assets, independently verify/attest the original ZIP and receipt,
and allow a separately reviewed formal promotion. No Rillframe consumer lock
or default path change follows from this observation alone.
