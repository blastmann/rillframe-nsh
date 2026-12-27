# Reviewed Windows desktop v1-r3 candidate

The existing hosted r2 workflow has two mutually exclusive, default-false
profile inputs. For r3 select `package_reviewed_r3=true` and
`package_reviewed_r2=false`. For r2 use the original input with r3 false.
Both use one Windows build job and the same independent two-subject hosted
attestation job; neither creates a GitHub Release. The r1/r2 published assets,
source refs and Android r6 remain immutable.

- Source ref: `codex/windows-desktop-release-source-r3`
- Source: `1dea92f4cba2f37a13fe622f4e74a39ddf780dba`
- Tree: `4a6a45ea8a298f732f7d00d8f1a4e728dfc838ac`
- Workflow: `.github/workflows/rillframe-windows-desktop-release-r2.yml`
- Intended tag: `nsh-windows-desktop-v1-r3`
- Candidate artifact: `nsh-windows-desktop-v1-r3-package-candidate`

The ABI baseline remains 1 (the existing v1/v2 and Windows owner/wake/D3D
queries remain). The additional v3 query has a separate 64-byte x64 table,
owner-controlled close and explicit mode-2 hidden synthetic evaluation
readback. Mode 0/1 cannot read back pixels. The only added PE export is
`nsh_desktop_embed_query_v3`. The new public header is 3,123 bytes, SHA256
`108d9a460466fd6ddc8ab3ed3963de7bf895de0d21f7596f01ee2eb48508cce9`.
The foreign packaged DLL must pass both original v1/r2 tests and the actual
v3 visible native close, payload/control wake isolation, hidden mode-2
bounded readback and wrong-thread/closed/mode rejection test. The Rust native
D3D harness additionally verifies cross-view snapshot refusal during a real
shared draw callback; the host tests include active quit-listener routing and
ordinary shared-draw refusal. The v3 bounds/queue/RAII unit suite and six source
regressions are mandatory. None of these synthetic tests claims real Rillframe
MPV playback, private data access, optical acceptance or production host switch.

The Cargo lock and Windows dependency manifest are byte-identical to r2.
The same 443-package exact reviewed audit is required, with only the exact new
source/tree and existing r2 manifest normalization. The 856 exact static
members add only the v3 header and update the public revision notice. An actual
replay from the immutable r2 package's 855 static members plus the exact v3
Git header/updated source notice matched all 856 hashes (4,303,918 bytes).
No new license selection, native SDK binaries or extra release assets.

- BOM SHA256: `d052619e7f226975f87f4d9baaa5c40afb9c832a707831e3ab9322050290476a`
- Policy SHA256: `fd6f6177845a9243bb8dd452423aaace3d1c3b80826c8a73805a6e9ed1f051b2`

The normal artifact contains only the same four release asset names (ZIP,
SHA sidecar, BOM and receipt). The attestation job verifies the complete
selected exact package before and after attesting its ZIP and receipt. Only
the original actual verified candidate bytes may be promoted after review,
not a second build/repack. Rillframe must pin the actual released r3 package,
validate all six exports and exact source/build attestations, and independently
accept native host composition/playback before any normal default change.
