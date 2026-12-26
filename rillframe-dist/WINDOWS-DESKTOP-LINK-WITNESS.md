# Windows desktop actual link witness (review-only)

The existing pinned public stable dry-run already builds the real x64 DLL,
checks its three exports/PE imports/path disclosure and runs both native ABI
fixtures. It produces a raw MSVC /MAP and its SHA in scratch. That is not a
linked BOM: Cargo inventory counts include host/build edges, and the pinned
release uses fat LTO and one codegen unit, so symbols may be merged/inlined.

This proposed explicit review_link_witness input (default false) leaves the
normal dry-run and protected release-input path unchanged. In the distinct
opt-in hosted main review-only invocation, the same cargo rustc run emits
bounded JSON compiler-artifact/build-script events and the existing map.
Collect events/digest before subsequent tests; correlate only observed
archive:object address rows with this actual build's compiler .rlib filenames
or static build-script link directives whose regular archive lives inside the
fresh owned Cargo target. Bound and hash correlated candidate bytes before
testing. Retain ambiguous/unbound/unmatched and nonarchive row counts, plus
the known native archive row observations (QuickJS/ring/zstd). An archive
basename correlation is **not** proof the exact hashed candidate was the
linker's input. A missing symbol or unmatched row is not omission. Full
command-level linker inputs, LTO contribution, dynamically loaded modules,
generated data and actual native third-party source remain separate gates.

After existing native fixtures, require original map/DLL digest unchanged,
bind exact hosted source/tree/lock/run identity and verified graph. Retain
only bounded sanitized JSON: public package IDs, mapped archive basenames
and candidate digests, aggregate counts, actual map/Cargo stream/graph
commitments, preexisting PE facts and toolchain version-observation hashes.
No raw map, symbol names, absolute paths, Cargo JSON, source, DLL, release
receipt or attestation is uploaded. Toolchain version observations are not a
verified MSVC binary identity. Complete link membership, linked BOM, notice
policy, release authorization and publication remain false.

The same protected approval/attestation flow remains disconnected. Witness
mode is rejected for non-hosted, skipped native-test, or reviewed-package
input. Only explicit review-authorized main manual dispatch can run this
mode after the patch is reviewed; no invocation or upload has been executed
in preparing this proposal. Offline synthetic tests exercise map parsing,
actual event-correlated regular-file hashes, ambiguity, outside-target
refusal and negative evidence claims.
