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

## Explicit pre-link proxy proof (optional, not promotion)

Fat LTO may yield zero archive-attributed map rows, including a successful
full map/native fixture review. Do not treat that as a missing dependency.
The independent review must conservatively cover **all 443 locked normal
and build packages**, including the notice stage, separate native/source
obligations and the actual reviewed distribution policy.

A second manual boolean (default false, requires existing link review)
adds an explicit x64 MSVC proxy for the first application DLL link only.
The pinned Rust compiler builds a small std-only forwarding shim, and the
host resolves the installed Visual Studio x64 default tool by its fixed
Installer vswhere and version file. The proxy forwards original argument
order to that absolute linker, commits to the ordered decoded argv, hashes
owned response bytes, and hashes recognizable direct .lib/.rlib operands
under the fresh owned Cargo target before invoking it. A held linker image
denies ordinary write/delete replacement during invocation; output records
its exact observed SHA/size and selected VC tools version. Recheck ordinary
input bytes after linking. Only one successful invocation is permitted;
the existing native tests and graph/map/DLL binding remain mandatory.

Response recognition is deliberately narrow (UTF-8/UTF-16LE BOM,
one literal token per line). Unresolved basename libraries, /DEFAULTLIB,
nested/unrecognized response syntax and external operands are not resolved.
All explicit /LIBPATH directives (including ordinary directory names without
an archive suffix and recognized response-file tokens) are counted as
unresolved search configuration in ordinal order. Their raw paths and
basenames are neither read nor emitted; this does not resolve SDK/CRT or
environment-based library searches. The quarantine independently requires
the full sanitized row schema and rejects extra fields, malformed ordinals,
duplicates and resolution claims. Earlier receipts remain historical evidence
and must not be reinterpreted as covering these previously omitted paths.
A proof with no actual direct archive observation fails rather than invents
one. The selected linker path is explicit and the forwarding process is
additional instrumentation; equivalence to rustc's default linker selection
or historical builds is not asserted. Existing release LTO/codegen
settings are unchanged. This is not a complete linker input set, a full
toolchain/signature proof, exact per-crate contribution, linked BOM, legal
policy, or release approval. No raw argv, response contents, native output,
paths or DLL are in the projected evidence artifact. Failed instrumentation
does not affect the default dry-run or protected release workflow. The
wrapper/compiler environment, response behavior and actual native linked
result remain to be proven by a separately authorized hosted run.
