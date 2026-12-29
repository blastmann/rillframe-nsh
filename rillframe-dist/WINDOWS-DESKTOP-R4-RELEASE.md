# Reviewed Windows desktop v1-r4 package candidate

The existing hosted r2/r3 package workflow adds one explicit, default-false
r4 profile; select only package_reviewed_r4=true. Mixed or zero selections
cannot run either build or attestation. No new workflow or GitHub Release is
created. The r1/r2/r3 source refs, published assets and policy remain immutable.

- Source ref: codex/windows-desktop-release-source-r4-candidate
- Source: 712c77097c1fed5e9a5f4a4713837355352920bb
- Tree: c46cd85c2136036c574c2d576fb1ea5df994296a
- Workflow: .github/workflows/rillframe-windows-desktop-release-r2.yml
- Intended tag: nsh-windows-desktop-v1-r4
- Candidate artifact: nsh-windows-desktop-v1-r4-package-candidate

The source fixes a conditional Windows image callback cancellation hazard
when TLS is unavailable or currently borrowed; it is not proof of any
particular native failure. The exact r4 source already ran the focused two
callback regressions (2/2) and existing Windows Rust tests
(1242 passed, 0 failed, 16 ignored) on Rust 1.99.1 in run 52527252506.
Generic strict Clippy failed in pre-existing files; the overall generic
CI result is not a pass. The release-specific candidate gate must repeat
the exact two-name inventory and both passing results in the same hosted
run alongside all r3 foreign ABI, D3D, owner and v3 tests. It does not
waive or report generic lint acceptance.

Cargo lock and Windows workspace dependency manifest are byte-identical
to r3. The same reviewed 443-package graph and 856 static members are
required; only the exact source/tree, BOM identity and public source
revision notice change. The six PE exports and all ABI headers are unchanged.

- BOM SHA256: 9a925a02ca9698c19e4bdf67ac0d16077f4ccf60fc0c5afb5e3d4fcd7ddd4580
- Policy SHA256: 6d2a7563d86ee7cdca3e3e1050a74b5e7eb3b4c9cb4b2cb1d9d1926157d39efc

A fresh main-branch first-attempt dispatch builds the exact reviewed source
once, verifies the unchanged tested DLL, graph and notice content, and emits
only the four normal release-input files. The separate hosted job verifies
the original downloaded candidate before and after attesting ZIP and receipt.
Promotion is a later reviewed action against the original bytes, never a
rebuild or repack. Rillframe consumer lock/default host changes remain separate
and require actual product acceptance.
