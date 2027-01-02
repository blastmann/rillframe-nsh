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

## Review-only successor to run 52644368236

Run 52644368236 independently verified the six exported ABI entry points,
43 direct DLL imports (no delayed imports), and the single extra
vcruntime140_1.dll compared to the unchanged r4 42-name contract. The exact
imported symbol inventory and toolchain attribution were not in v1 evidence.
Upstream 59f874b73430cb5d100bbb45829793d304004524 introduced an MSVC C++
exception barrier for RichEdit; its build.rs uses cc and /EHs /EHc- /Gy.
The new runtime is plausibly related; this is not a link-provenance conclusion.
The Microsoft C++ team documents x64 FH4 exception handling and the new runtime:
https://devblogs.microsoft.com/cppblog/making-cpp-exception-handling-smaller-x64/

V2 requires the actual import name thunk inventory of this exact runtime,
static exports present in the canonical held AMD64 System32 file, Microsoft
Authenticode status/subject and file identity, ACL owner/rules and conservative
write/delete observations, link map and C++ source digests, and build-script
output fingerprints. It uploads no runtime/producer binary or raw compiler/map
output. It never admits the new import to native execution. The current
observation reports incomplete toolchain identity, effective ACL verification,
and future child search proof as false; an independent reviewer must not treat
these observations as authorization.

Next reviewed gate (separate commit, no broad whitelist):

- Require exactly the same 43 direct names, zero delayed names, all six exports,
  and exact independently reviewed imported symbols. Any ordinal, unrecognized
  symbol, duplicate module, changed source/lock or unexplained linker row fails.
  Attribute every imported symbol to an exact pinned MSVC import library and
  selected archive object(s), with actual cl.exe/link.exe version/hash, import
  library hash, complete compile/link arguments and source correspondence.
  A source snippet alone is not attribution.
- Establish Microsoft trust chain and code-signing usage, valid signature,
  expected verified runtime export symbols, canonical held System32 handle,
  exact DLL hash/version and effective write/create/delete/rename protection
  of the file and all ancestors against untrusted principals. Reject reparse
  paths, ambiguity, missing signatures or invalid ACL evidence. Do not copy
  or execute the runtime from Python, another app, or a user directory.
- Foreign fixtures currently use ctypes.CDLL(absolute, winmode=0x900).
  Microsoft's documented search order considers already-loaded modules
  before the directory search; LOAD_LIBRARY_SEARCH_DLL_LOAD_DIR also searches
  the candidate directory. Parent inspection alone is insufficient. Enumerate
  actual same-name modules in each child before and after load; reject
  ambiguous/noncanonical preloaded runtime instead of unloading Python
  dependencies. Assert candidate dir has no runtime shadow, use held trusted
  handle and deterministic search, and verify post-load exact mapped module.
  Rust test EXE launch imports resolve before test main: static PE inspect
  every EXE, trusted executable dir/working directory/environment, verify
  actual mapping from a separately reviewed launcher/child proof. If these
  proofs cannot be established without loading unapproved code, keep NOT_RUN.
  https://learn.microsoft.com/en-us/windows/win32/api/libloaderapi/nf-libloaderapi-loadlibraryexw
  https://learn.microsoft.com/en-us/windows/win32/dlls/dynamic-link-library-search-order
- After independent review, run both C++ guard tests in addition to the existing
  owned native/foreign/D3D fixtures. Keep prior evidence and v1 verifier valid.
- Windows runner availability does not imply consumer redistributability.
  Review Microsoft versioned redist terms and matching MSIX VCLibs Desktop
  framework separately; do not package a Windows or Python runtime copy.
  https://learn.microsoft.com/en-us/cpp/windows/latest-supported-vc-redist
  https://learn.microsoft.com/en-us/cpp/windows/redistributing-visual-cpp-files
  https://learn.microsoft.com/en-us/troubleshoot/developer/visualstudio/cpp/libraries/c-runtime-packages-desktop-bridge
  No signed MSIX/package identity, installation or Store readiness conclusion
  follows from this observation.

The graph also has 18 exact registry archive identities with no matched notice
paths despite verified source hashes. Obtain each exact Cargo.lock crate archive
from crates.io or producer cache, recompute checksum, safely inspect archive
members and Cargo.toml license/license-file provenance, normalize exact notice
paths, and independently hash required copyright/license files. For a missing
archive notice use an exact pinned original repository revision and prove the
archived source correspondence before taking any upstream notice. Evaluate
generated/native subtrees and transitive materials as well (QuickJS JIT,
Khronos-generated headers, CRC32C, fonts etc.); build-only scope is not approval
or automatic exclusion. Do not invent SPDX-only notice material. Where the r4
graph has the same archive SHA, reuse a notice only with exact bytes and
provenance. Linked BOM and source/relink completeness remain separate gates.


## V3: Windows PowerShell environment preflight and partial evidence

Run 52652903585 (attempt one, job 162942247675) successfully compiled the
fresh CLI and DLL, then failed at runtime-import-observation because the
Windows PowerShell process could not autoload Microsoft.PowerShell.Security.
An actual local read-only A/B reproduced the same CouldNotAutoloadMatchingModule
with inherited PowerShell Core PSModulePath, and explicit import then produced
FormatXmlUpdateException. Restricting *only the spawned Windows PowerShell
process* to the canonical System32 WindowsPowerShell/v1.0/Modules path
reproduced successful signature inspection. No global profile, policy or
environment mutation is made.

The v3 evidence recipe explicitly imports only the canonical Management,
Utility and Security built-in manifests, disables module autoload, checks
command-module identities, and uses a minimal child environment with no GitHub
credentials or inherited PowerShell Core module search. The exact held runtime
file, PE architecture, Authenticode and ACL query are exercised before long
Cargo compilation. The local read-only fixed query observed a canonical AMD64
runtime, a valid Catalog signature whose actual subject CN was Microsoft
Windows, issuer Microsoft Windows Production PCA 2026 RSA2048-SHA256, and all
three ACL records. The existing conservative exact Microsoft Corporation CN
observation remained false; no new signer/path/symbol policy approval follows.

A post-build query failure retains a separate, strictly validated partial
runtime observation binding the exact DLL digest, imported symbol inventory,
link map/source/compiler evidence candidates and process search observation.
The systemRuntime field is null until the query completes. A partial-only
receipt is accepted solely as PRODUCER_OBSERVATION_FAILED at
runtime-import-observation; all native results remain NOT_RUN. The earlier
system preflight itself is recorded separately and cannot claim imported symbol
exports. Both older v1/v2 receipts remain readable and unchanged, and there
remain only four metadata/checksum upload members. No binary, raw map or runtime
copy is uploaded. Successful environment preflight is not native admission;
the strict old 42 import rule and all authority flags remain unchanged.

## Combined 0.11.1 final source observation (v4)

The exact combined source/lock milestone is fdb1e991146ce5cd8cdb0c43b82997183abb104a, tree 0ac582c5ae91db5cd29ac6fc92043eeb9ca89f7c. Exact actual Cargo.lock SHA4417a2b850fec4fea659715cbe6a492040fde86a2d882fb7d459cb4b383f9a9f; same-run graph required 418/441 and exact current 15 archive/28 root notice candidates from the original combined resolver receipt. Candidate notices are not legal/linked approval. Prior successful source tests and v3 import observation retain their original scope; v4 must not claim that the new combined source already passed compiled native tests. The completed resolver-only mode is removed from this registered workflow; original commits, receipts and lock stay durable.

Single exact own-fork #55 branch manual observer mode, default false. Use official VS installation locator and exact default x64 toolset; capture cl, link, dumpbin file identity and version banners before compilation, explicitly select linker, verify actual guard compile command against selected cl and effective /EHs /EHc- /Gy with no FH4 override, observe exact guard object/archive/dumpbin symbols and final PE imports, bounded private runner linker trace with /VERBOSE:LIB. Only hashes, known flags/numbers/boolean indications exported; not raw logs/paths or binaries. Missing causal trace is explicitly unresolved, not inferred from requested flags. Existing runtime system preflight and v3 partial observation remain strict; all provenance/trust/release authorities false. No v4 desktop DLL native or Rust test execution, even if the old import list matches; exact 3 foreign and 28 native names remain NOT_RUN until independent runtime signer/effective ACL/controlled child module search and full legal/link/relink trust gates are reviewed. Actual same-source CLI fixture and DLL compilation and C header checks are observation only. Preserve exact earlier receipt statuses, including original FH4 runtime import review. No upload of raw DLL or new private storage without approval; if no approved quarantine, later full verification may need rebuild on exact recipe. No release/publication/consumer switch.

The v4 graph verifier pins canonical selected identities (name/version/scope) reconstructed from actual v3 cargo-review SHA0a1b2786adf96c2815872e2ccf500d90fc2bf73777d500077f3fb4814a0d9da5 and definitive combined resolver deltas; selected document SHAad1825dbcd50138767881cdd79dbec63706ee8e2e14b4f7f40c9b0fae76ba84d, canonical rows SHA2134899a5a050deffa328404b0880d3ce9fc92e43b2d6147616ba164ce026aca. Exact 418 normal and 441 aggregate scope rows required, plus locked source, target and features; no substitution/duplicate/scope mutation. Evidence-only failure receipts require exact NOT_RUN for every foreign/native test and coherent known stage fields, no invented failure verdicts for unexecuted tests.

### Actual combined v4 preflight failure and retained graph proof

Run 52674306841 / job 163012795485 at exact source recipe 10a3c8518c06941464098bf2a3e75c780dad21cb/tree c337d39c4be46bce58bbffed428f214068c82b76 ended `PRODUCER_OBSERVATION_FAILED` at `toolchain-preflight`, before CLI/DLL compilation. Actual graph 418/441 and exact canonical selected digest 2134899a5a050deffa328404b0880d3ce9fc92e43b2d6147616ba164ce026aca; 15 archives and 28 original root notice candidates matched. System runtime preflight observed Valid signature; trust and effective access still not verified. All 28 native and 3 foreign tests NOT_RUN, no C header or product build. Exact original safe four metadata members retained at `producer-evidence-history/52674306841/`: artifact18208034350 ZIP48298B SHA511b4f21a7bcecccf7a7b656bc45eebed0cf74add3b33569fd3ac985626983fd, receipt SHA c3406dfad8bd8037c12298ab5c93fb292b68b20b8bce6d4efe89c1433e6eb696, graph SHA267f337e07edd40bf18574fa96a17ddf3c10adfd85fad4fd64827a8dc8f1b82c, workspace asset SHA4172b2c8e3738e1472fa2cfec3dac729e3bf3187d0736d423598ed26cf9c0c2c. Original receipt has only the coarse failed stage; no invented hosted substage.

Deterministic read-only Windows replay identified mixed-case environment lookup against a copied uppercase Windows environment dictionary, an official localized Chinese x64 compiler banner, and exact LINK/DUMPBIN help-only exit1100. These are narrowly corrected: case-insensitive unique environment key (no path fallback), precise known English/Chinese x64 CL banner and numeric identity, help-only return1100 with accepted official numeric banner; actual compile/link command still requires exit0. All three exact local read-only probes subsequently passed. New producer failure receipts include finite diagnostic stage/reason and completed safe tool hashes/version identities, not raw output/paths. No claim that local toolset equals hosted or that successful probe equals complete provenance/trust. Exact combined source and lock, graph/notice and no-native authority unchanged.

### Actual combined Windows compile and link-observation hold

Run 52675322830 / job 163016166967 at exact `cd460f3c7c8a1dbd3b5e4c5cc5323cd35a042462` / `dfd96d20f2c1b05634822cfbf5711029a9bccb5e` completed after 41m50s with `PRODUCER_OBSERVATION_FAILED` at `toolchain-link-observation`. Actual 418/441 graph and 15 archives/28 root notices matched. Actual locked same-source CLI 95,918,080 bytes SHA1020205f6f972cbb8c6022f0166d4c6c3551741416ead2c7bb24a14a7e8139ea, version `nsh 0.11.1 (cd460f3)`, both exact fixture bundles compiled. Actual Windows AMD64 DLL 49,129,472 bytes SHA213b2b6166e2a176c9a84766992f92b0c7de4f89f9b5ac6755e73bd6d1f56e1b, six expected exports/43 direct imports/zero delay; extra only vcruntime140_1.dll, one INT symbol __CxxFrameHandler4. Actual hosted cl19.52.37032/link+dumpbin14.52.37032.0 observed, exact guard compiler hash matches cl preflight; guard archive 4122 bytes SHA50d90e9a8bc81fbd2848f13f349b47ef27d40caf0b4bec381ca8fbc775d34740, link map61,134,627 bytes SHAdded9807e10205961c71da7ab4232f5d0f22f5cede053372d534306ab571a103, two matching VCRUNTIME140_1.dll rows. Existing runtime static observation only, no signer/effective access/search trust. Final detailed toolchain link capture absent; all 28 native and 3 foreign tests NOT_RUN, C headers NOT_RUN, no package/release.

Artifact18210334001 ZIP50405B SHA67a2d731d1ac6489a7759a1b508d30b0fa5a71c395f8d8598451f872e9434a9f; original safe four metadata members retained at `producer-evidence-history/52675322830/`. Receipt cfcf82866d2d5f185f1f675857ceb50837408ca28e52dbca0f143490e0893683, graph0fcc6f8e62fab6cc5bcc122d24f32b547696f3cec30c261ef85619a386e701e4, workspace asset4172b2c8e3738e1472fa2cfec3dac729e3bf3187d0736d423598ed26cf9c0c2c. No raw DLL/object/ZIP/log uploaded; original coarse link capture failure is not rewritten.

Deterministic source reason: exact locked cc1.8.0 archive SHA6651c9ed80effdc7db0ff72512157f901af5e3549e341e24b1dd4887d836d838, public `src/command_helpers.rs` 407-409 always creates hashed `.o` object even for MSVC; 658 passes concatenated `-Fo<dst>`. The previous `*.obj` search cannot see this object. Bind exact single actual `-Fo<out>/<16 lowercase hex>-cxx_guard.o`, verify ordinary AMD64 COFF (or Microsoft BigObj) and exact guard archive member basename plus byte equality, never broad directory discovery. Finite bounded capture stage and completed safe hashes retained on future failures. Existing actual compile/runtime static observations remain valid; no invented object or dumpbin trace. The ended runner did not export raw object/DLL, so final detailed capture would need exact same-source future build. Review runtime trust/licensing and any combined product verification first to avoid redundant builds. No native load or release authority added.
