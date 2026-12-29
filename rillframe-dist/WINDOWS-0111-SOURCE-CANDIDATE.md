# NSH 0.11.1 Windows source candidate

This is a source-validation lane, not a release or product-runtime switch.
The existing `Windows` Action adds one default-false manual input. A reviewed
non-main candidate branch, its exact commit/tree and first attempt are
required. When selected, only the new validation job runs; ordinary upstream
Windows PR/scheduled/manual CI remains unchanged when not selected. The job
has contents-read permission, an exact Windows runner/toolchain, no upload,
no attestation and no Release creation. A source-gate failure is not a pass.

## Migration scope

- Upstream tag `v0.11.1`: `9b9260cd8ce04e797729e424c6188f79715bce85`,
  tree `e496987694122c944f96afd6172b954a14aa07db`.
- Retain the Rillframe desktop C ABI v1/v2/v3, owner-close/wake, counted D3D11
  target and callback TLS-safe cancellation with their source fixtures. Six
  published ABI header byte hashes are unchanged from r4.
- Preserve 0.11.1 per-window deferred/hosted focus, accessibility-only focus,
  pointerless RichEdit keyboard sink, dialog input/default return and Unicode
  text processing. Bind Return/Space physical activation to its owner window
  and view; cancel on matching blur/modal/removal without clicking stale views.
- The `Cargo.lock` change is exactly one existing `serde` dependency edge in
  `nsh-platform-windows` (new optional desktop feature). Cargo lock generation
  is **NOT_RUN** here; the hosted `--locked` compilation is mandatory evidence.
- Windows 0.11.1 generic upstream CI stays strict. The candidate test path is
  independent of generic lint; a targeted pass does not assert generic CI pass.

## Actual validation required

The source lane runs source contracts and the exact reviewed 21-test inventory
with the old release's explicated feature set `desktop-d3d11,net,websocket,media,
webp,svg,shader,crypto,zlib`, Rust 1.99.1 and x86_64-pc-windows-msvc. It verifies
that each selected test executes and passes rather than silently filtering it
out. The D3D owner fixture must be present in the test inventory but is not run
here: the matching 0.11.1 fixture compiler and verified fixture bundle belong
to the separate producer package gate. No former 0.9 fixture compiler is used.

The r4 producer's old immutable source, 443-package target graph, 856 static
members, reviewed BOM/policy, Release assets and ZIP/receipt attestations are
not a 0.11.1 release proof. A fresh reviewed versioned producer source pin,
new target feature graph and attributable license/notice inventory, matching
0.11.1 fixture compiler, native Rust + foreign ABI/D3D/PE tests, verified DLL
and source/ABI manifest, package checksums and separate exact ZIP+receipt
attestation/promotion are required before any new Release and consumer lock.
The existing r4 package and application default path remain unchanged.
