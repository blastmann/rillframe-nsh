# Windows 0.11.1 package-only adapter (source review pending)

Main base: 6d56c77708d1f3fa7cf6c342a3031f56b560088f /
1cde1492d3bcd6de82e457d81b11baf1ceee2714. Apply together with the earlier
three-file dormant intake contract, not to the unrelated #55 producer ancestry.
No formal package, publication, upload, build, dispatch or consumer change.

The producer's exact original raw candidate ZIP and five independent same-run
metadata artifact byte sets must match. The adapter checks bounded stored ZIP,
exact known entries and digests, pending manifest identity and false authority,
compares independent evidence byte-for-byte, and binds five later receipts,
review policy, BOM, source closure and static files to the same declaration.
Recipe and transport member commitments use exact canonical JSON equality:
booleans and floating-point aliases cannot substitute for integer identifiers
or sizes. Both archive provenance and outer release receipt commit to the
canonical intake declaration SHA-256 and explicitly preserve the complete raw
artifact, same-job and later independent review commitments, including their
receipt hashes and source/run identities. Rebinding a reviewed later receipt
or artifact identity changes both outputs while preserving the original
binary bytes.
Actual trusted official artifact/run/step verification and source/rights/relink
review must be supplied by a separately reviewed hosted caller; this pure
module cannot authenticate CI by itself. A fake test callback is not an
external verifier. Missing or failing verifier denies rendering, and outputs
are candidate bytes only, not filesystem writes or publication authority.

Reuse legacy deterministic conventions (sorted ZIP entries, 1980 timestamp,
mode 0644, fixed deflate6, canonical sorted indented ASCII JSON, SHA256 sidecar,
existing outer archive/BOM/receipt names). Keep original DLL at established
bin/nsh_platform_windows.dll; preserve original same-source CLI at bin/nsh.exe.
Six 0.11.1 public ABI headers, the exact public root `LICENSE-APACHE`, and
reviewed notice members are pinned. The root license is the original 10,297
bytes (SHA-256 `ec75427ad955e3c740f22e7dc3f6db6fc5b2cc1d9135c2af91cece8dd47a2d38`,
Git blob `abbb0695da8ff8f9e963098c0dc756f31d231234`) at main and the reviewed
producer/source ancestry. Its policy pin must match that immutable value; it
is not substituted or confused with third-party BOM notice references.
Notice paths use exactly `licenses/<component>/<file>` with the consumer's
bounded ASCII names, no Windows device names, trailing dots, case-aliased
parents, or extra path levels. The legacy consumer still requires a separate
schema/ABI update before switching defaults.
Use an explicitly new schemaVersion 2 provenance/receipt and a distinct
versioned 0.11.1 release identity. This must not pass the old r4 consumer
validator by accident. Actual 0.11.1 consumer ABI and CLI usage must be
verified and its exact lock/manifest consumer adapted before default switching.

Legacy build-windows-desktop-release.py package() is not reusable directly:
reviewed_legal fixes legacy LOCK/FEATURES, legacy DLL cap64MiB and ZIP96MiB,
and the payload omits CLI. Never call legacy build() or trigger Cargo simply
to package already retained/tested original bytes. Here the renderer carries
the newly reviewed exact source identity and actual immutable raw input bytes.
Actual release-policy/BOM material and complete selected linked closure must
be approved; shape and notice references are not rights proof. The renderer
requires the official review callback and has no production entrypoint.
Attestation follows creation, binding exact archive and receipt SHA; an
independent main role verifies authenticated same-run package outputs and
Sigstore before separate promotion. Never use synthetic tests as an actual
source, foreign, rights, relink, package, attestation or release result.

Small remaining gap: implement the official verifier in the existing main
package-only role after actual reviewed candidate artifact and rights/source/
relink evidence exist, using existing verify-windows-desktop-attested-input.py
official run/artifact/statement reading patterns adapted to the #55 lineage,
actual new roles and version. No API credentials or data in pure adapter.
